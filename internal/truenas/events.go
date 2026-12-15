package truenas

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Event sources the client may subscribe to. All are reads (design §4, D32);
// Subscribe refuses any other name.
const (
	SourceAppLogs  = "app.container_log_follow"
	SourceAppStats = "app.stats"
)

var readSources = map[string]bool{SourceAppLogs: true, SourceAppStats: true, SourceJobs: true}

// ErrSourceRefused is returned for an event source that is not allowlisted.
var ErrSourceRefused = errors.New("truenas: event source is not an allowlisted read")

// SourceEvent is one collection_update for a subscribed event source.
type SourceEvent struct {
	Kind   EventKind
	Fields json.RawMessage
}

// Subscription is a live event-source subscription on the shared connection.
// Read C until it closes, then Err; always Close it.
type Subscription struct {
	C <-chan SourceEvent

	c        *Client
	name     string
	ch       chan SourceEvent
	id       json.RawMessage // core.subscribe result, passed back to core.unsubscribe
	dropped  int             // events lost to a full buffer; guarded by Client.mu
	lossless bool            // set before registration: wait for the consumer instead of dropping
	done     bool            // guarded by Client.mu
	err      error           // guarded by Client.mu; why C closed
}

const subBuffer = 1024

// logBuffer is the buffer of an app log subscription.
const logBuffer = 16384

// backpressureWait is how long the read loop waits for a slow consumer of a
// lossless subscription before dropping the event.
const backpressureWait = 250 * time.Millisecond

// Err is why C was closed: nil after Close, ErrNotConnected if the session
// ended, or the middleware's notify_unsubscribed error.
func (s *Subscription) Err() error {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	return s.err
}

// Subscribe starts core.subscribe for name (an allowlisted source, with its
// parameters after a colon, for example `app.container_log_follow:{...}`).
// Events whose collection equals name arrive on C. The subscription is
// registered before the call, so no early event is lost.
func (c *Client) Subscribe(ctx context.Context, name string) (*Subscription, error) {
	if !readSources[strings.SplitN(name, ":", 2)[0]] {
		return nil, ErrSourceRefused
	}
	buf := subBuffer
	if strings.HasPrefix(name, SourceAppLogs) {
		buf = logBuffer // a long tail arrives in a burst
	}
	ch := make(chan SourceEvent, buf)
	s := &Subscription{C: ch, c: c, name: name, ch: ch, lossless: strings.HasPrefix(name, SourceAppLogs)}
	c.mu.Lock()
	if c.conn == nil {
		c.mu.Unlock()
		return nil, ErrNotConnected
	}
	if c.subs == nil {
		c.subs = map[string][]*Subscription{}
	}
	c.subs[name] = append(c.subs[name], s)
	c.mu.Unlock()
	var id json.RawMessage
	if err := c.call(ctx, "core.subscribe", []any{name}, &id); err != nil {
		s.finish(nil)
		return nil, mapAuthz("core.subscribe", err)
	}
	c.mu.Lock()
	s.id = id
	c.mu.Unlock()
	return s, nil
}

// Close ends the subscription: core.unsubscribe, then C closes. It is safe to
// call more than once and after the session has ended.
func (s *Subscription) Close() {
	s.c.mu.Lock()
	id, done := s.id, s.done
	s.c.mu.Unlock()
	s.finish(nil)
	if done || len(id) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.c.cfg.RequestTimeout)
	defer cancel()
	if err := s.c.call(ctx, "core.unsubscribe", []any{id}, nil); err != nil && !errors.Is(err, ErrNotConnected) {
		s.c.log.Warn("core.unsubscribe failed", "source", strings.SplitN(s.name, ":", 2)[0], "err", err)
	}
}

// finish removes s and closes C, recording err (nil = closed by us).
func (s *Subscription) finish(err error) {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	s.c.finishLocked(s, err)
}

func (c *Client) finishLocked(s *Subscription, err error) {
	if s.done {
		return
	}
	s.done, s.err = true, err
	list := c.subs[s.name]
	for i, x := range list {
		if x == s {
			list = append(list[:i:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(c.subs, s.name)
	} else {
		c.subs[s.name] = list
	}
	close(s.ch)
}

func (c *Client) endSubsLocked(err error) {
	for _, list := range c.subs {
		for _, s := range append([]*Subscription(nil), list...) {
			c.finishLocked(s, err)
		}
	}
}

// dispatchSource delivers a collection_update to the subscriptions of its
// collection and reports whether it was one (so the alert path skips it).
// A full buffer drops the event rather than stall the read loop.
func (c *Client) dispatchSource(params json.RawMessage) bool {
	var u collectionUpdate
	if json.Unmarshal(params, &u) != nil {
		return false
	}
	c.mu.Lock()
	list := append([]*Subscription(nil), c.subs[u.Collection]...)
	if len(list) == 0 {
		c.mu.Unlock()
		return false
	}
	ev := SourceEvent{Kind: u.kind(), Fields: u.Fields}
	var full []*Subscription
	for _, s := range list {
		select {
		case s.ch <- ev:
		default:
			if s.lossless {
				full = append(full, s)
			} else {
				s.dropped++
				c.dropped.Add(1)
			}
		}
	}
	c.mu.Unlock()
	// A lossless subscription (app logs: a long tail must not lose lines)
	// makes the read loop wait for its consumer, up to backpressureWait.
	for _, s := range full {
		deadline := time.Now().Add(backpressureWait)
		for {
			c.mu.Lock()
			sent := s.done
			if !sent {
				select {
				case s.ch <- ev:
					sent = true
				default:
				}
			}
			c.mu.Unlock()
			if sent {
				break
			}
			if time.Now().After(deadline) {
				c.mu.Lock()
				s.dropped++
				c.mu.Unlock()
				c.dropped.Add(1)
				break
			}
			time.Sleep(time.Millisecond)
		}
	}
	return true
}

// handleUnsubscribed ends the subscription named by a notify_unsubscribed,
// surfacing the middleware's error.
func (c *Client) handleUnsubscribed(params json.RawMessage) {
	var p struct {
		ID    json.RawMessage `json:"id"`
		Error *struct {
			Error  json.RawMessage `json:"error"`
			Reason string          `json:"reason"`
		} `json:"error"`
		Collection string `json:"collection"`
	}
	if json.Unmarshal(params, &p) != nil {
		return
	}
	var cause error
	if p.Error != nil {
		msg := p.Error.Reason
		if msg == "" {
			msg = string(p.Error.Error)
		}
		cause = fmt.Errorf("truenas: subscription ended: %s", msg)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, list := range c.subs {
		for _, s := range append([]*Subscription(nil), list...) {
			if (len(p.ID) > 0 && string(s.id) == string(p.ID)) || (p.Collection != "" && p.Collection == s.name) {
				c.finishLocked(s, cause)
			}
		}
	}
}

// CollectOpts bounds Collect. Zero Max means no count limit; zero Quiet or
// Total means no such timeout.
type CollectOpts struct {
	Max   int           // stop after this many events
	Quiet time.Duration // stop when no event arrives for this long
	Total time.Duration // stop after this long overall
}

// Collect subscribes to name, gathers events until a stop condition (Max
// events, Quiet silence, Total time, ctx done, or the subscription ending),
// then unsubscribes. If the subscription ended with an error and no events
// arrived, that error is returned; otherwise the events gathered are.
func (c *Client) Collect(ctx context.Context, name string, o CollectOpts) ([]SourceEvent, error) {
	var out []SourceEvent
	_, err := c.CollectFunc(ctx, name, o, func(ev SourceEvent) { out = append(out, ev) })
	return out, err
}

// Why a collection stopped (CollectResult.Stop).
const (
	StopMax   = "max"   // Max events arrived
	StopQuiet = "quiet" // silence for Quiet
	StopTotal = "total" // Total time ran out
	StopCtx   = "ctx"   // the context ended
	StopEnded = "ended" // the subscription ended (link lost, or the middleware refused it)
)

// CollectResult says how a collection ended.
type CollectResult struct {
	Stop    string // one of the Stop constants
	Events  int    // events delivered to fn
	Dropped int    // events lost to a full buffer on this subscription
	SubErr  error  // why the subscription ended, when Stop is StopEnded
}

// CollectFunc is Collect handing each event to fn as it arrives, keeping
// none: memory stays bounded however many events come (D35). The ctx error
// is returned when ctx ends first; the events seen so far were already
// delivered.
func (c *Client) CollectFunc(ctx context.Context, name string, o CollectOpts, fn func(SourceEvent)) (CollectResult, error) {
	var res CollectResult
	n := 0
	s, err := c.Subscribe(ctx, name)
	if err != nil {
		return res, err
	}
	defer s.Close()
	finish := func(stop string) CollectResult {
		c.mu.Lock()
		res.Dropped = s.dropped
		c.mu.Unlock()
		res.Stop, res.Events = stop, n
		return res
	}
	var total, quiet <-chan time.Time
	if o.Total > 0 {
		t := time.NewTimer(o.Total)
		defer t.Stop()
		total = t.C
	}
	var qt *time.Timer
	if o.Quiet > 0 {
		qt = time.NewTimer(o.Quiet)
		defer qt.Stop()
		quiet = qt.C
	}
	for {
		select {
		case ev, ok := <-s.C:
			if !ok {
				res.SubErr = s.Err()
				if res.SubErr != nil && n == 0 {
					return finish(StopEnded), res.SubErr
				}
				return finish(StopEnded), nil
			}
			n++
			fn(ev)
			if o.Max > 0 && n >= o.Max {
				return finish(StopMax), nil
			}
			if qt != nil {
				if !qt.Stop() {
					select {
					case <-qt.C:
					default:
					}
				}
				qt.Reset(o.Quiet)
			}
		case <-quiet:
			return finish(StopQuiet), nil
		case <-total:
			return finish(StopTotal), nil
		case <-ctx.Done():
			return finish(StopCtx), ctx.Err()
		}
	}
}

// LogEvent is one app log line from the app.container_log_follow source.
type LogEvent struct {
	Data      string
	Timestamp *string
}

// AppContainer is one container of a running app (app.query
// active_workloads.container_details).
type AppContainer struct {
	ID          string `json:"id"`
	ServiceName string `json:"service_name"`
	Image       string `json:"image"`
	State       string `json:"state"`
}

// AppWithContainers is an app.query row for the log tool.
type AppWithContainers struct {
	Name            string `json:"name"`
	State           string `json:"state"`
	CustomApp       bool   `json:"custom_app"`
	ActiveWorkloads struct {
		ContainerDetails []AppContainer `json:"container_details"`
	} `json:"active_workloads"`
}

// AppsWithContainers runs app.query with the fields the log tool needs.
func (c *Client) AppsWithContainers(ctx context.Context) ([]AppWithContainers, error) {
	var apps []AppWithContainers
	if err := c.query(ctx, "app.query", sel("name", "state", "custom_app", "active_workloads"), &apps); err != nil {
		return nil, err
	}
	return apps, nil
}

// AppLogs reads the newest lines of one container through the
// app.container_log_follow event source (APPS_READ), handing each line to fn
// as it arrives (nothing is kept here). tail_lines is always a number (null
// would mean every line); collection stops at that many lines, after quiet
// of silence, or after total. It never follows.
func (c *Client) AppLogs(ctx context.Context, app, containerID string, lines int, quiet, total time.Duration, fn func(LogEvent)) (CollectResult, error) {
	arg, err := json.Marshal(map[string]any{"app_name": app, "container_id": containerID, "tail_lines": lines})
	if err != nil {
		return CollectResult{}, err
	}
	return c.CollectFunc(ctx, SourceAppLogs+":"+string(arg), CollectOpts{Max: lines, Quiet: quiet, Total: total}, func(ev SourceEvent) {
		if ev.Kind != EventAdded {
			return
		}
		var f struct {
			Data      string  `json:"data"`
			Timestamp *string `json:"timestamp"`
		}
		if json.Unmarshal(ev.Fields, &f) != nil {
			return
		}
		fn(LogEvent{Data: f.Data, Timestamp: f.Timestamp})
	})
}

// AppLogsAll is AppLogs gathering every line (tests and small reads only).
func (c *Client) AppLogsAll(ctx context.Context, app, containerID string, lines int, quiet, total time.Duration) ([]LogEvent, error) {
	var out []LogEvent
	_, err := c.AppLogs(ctx, app, containerID, lines, quiet, total, func(e LogEvent) { out = append(out, e) })
	return out, err
}
