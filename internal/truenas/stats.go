package truenas

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

// statsSource is the event source of get_app_stats (design §5, D32): one
// event after one 2 s interval. APPS_READ.
const statsSource = SourceAppStats + `:{"interval": 2}`

// statsWait bounds the wait for the first event.
const statsWait = 6 * time.Second

// AppStat is one app's sample from the app.stats event source. Network rates
// are per second (already so in the event); blkio and memory are bytes.
type AppStat struct {
	Name        string
	CPUPercent  float64
	MemoryBytes int64
	NetRxPerSec float64
	NetTxPerSec float64
	BlkioRead   int64
	BlkioWrite  int64
}

// rawStat is the wire shape; unknown fields are ignored.
type rawStat struct {
	AppName string  `json:"app_name"`
	Memory  float64 `json:"memory"`
	Blkio   struct {
		Read  float64 `json:"read"`
		Write float64 `json:"write"`
	} `json:"blkio"`
	CPU      float64 `json:"cpu_usage"`
	Networks []struct {
		Rx float64 `json:"rx_bytes"`
		Tx float64 `json:"tx_bytes"`
	} `json:"networks"`
}

func parseStats(fields json.RawMessage) ([]AppStat, error) {
	var list []rawStat
	if err := json.Unmarshal(fields, &list); err != nil {
		var one rawStat
		if err2 := json.Unmarshal(fields, &one); err2 != nil {
			return nil, fmt.Errorf("truenas: undecodable app.stats event: %w", err)
		}
		list = []rawStat{one}
	}
	out := make([]AppStat, 0, len(list))
	for _, r := range list {
		if r.AppName == "" {
			continue
		}
		s := AppStat{Name: r.AppName, CPUPercent: r.CPU, MemoryBytes: int64(r.Memory),
			BlkioRead: int64(r.Blkio.Read), BlkioWrite: int64(r.Blkio.Write)}
		for _, n := range r.Networks {
			s.NetRxPerSec += n.Rx
			s.NetTxPerSec += n.Tx
		}
		out = append(out, s)
	}
	return out, nil
}

// statsIdle is how long the subscription stays open after the last call
// (D34).
const statsIdle = 5 * time.Minute

// warmStats is one open app.stats subscription. Fields are guarded by
// Client.stats.mu.
type warmStats struct {
	sub    *Subscription
	first  chan struct{} // closed on the first sample, or when the subscription ends
	closed bool          // first is closed
	sample []AppStat     // newest sample received since the subscription began
	have   bool
	dead   bool
	err    error
	stop   func() bool // idle timer
}

// statsWarm holds the current warm subscription.
type statsWarm struct {
	mu  sync.Mutex
	cur *warmStats
	// afterFunc schedules f after d and returns its stop func (nil: time.AfterFunc);
	// tests inject a fake clock.
	afterFunc func(d time.Duration, f func()) (stop func() bool)
}

func (sw *statsWarm) schedule(d time.Duration, f func()) func() bool {
	if sw.afterFunc != nil {
		return sw.afterFunc(d, f)
	}
	return time.AfterFunc(d, f).Stop
}

// SetStatsClock replaces the idle timer's clock (tests): after schedules f
// after d and returns its stop func.
func (c *Client) SetStatsClock(after func(d time.Duration, f func()) (stop func() bool)) {
	c.stats.mu.Lock()
	c.stats.afterFunc = after
	c.stats.mu.Unlock()
}

// AppStats returns the newest app.stats sample. The subscription stays open
// until 5 min after the last call or a link drop (D34): a call that finds a
// sample received since the subscription began answers from it at once; a
// cold call waits for the first event (within 6 s).
func (c *Client) AppStats(ctx context.Context) ([]AppStat, error) {
	sw := &c.stats
	sw.mu.Lock()
	w := sw.cur
	if w == nil || w.dead {
		sub, err := c.Subscribe(ctx, statsSource)
		if err != nil {
			sw.mu.Unlock()
			return nil, mapAuthz("app.stats", err)
		}
		w = &warmStats{sub: sub, first: make(chan struct{})}
		sw.cur = w
		go c.pumpStats(w)
	}
	if w.stop != nil {
		w.stop()
	}
	w.stop = sw.schedule(statsIdle, func() { c.closeStats(w) })
	if w.have {
		out := w.sample
		sw.mu.Unlock()
		return out, nil
	}
	sw.mu.Unlock()

	t := time.NewTimer(statsWait)
	defer t.Stop()
	select {
	case <-w.first:
	case <-t.C:
		c.closeStats(w)
		return nil, errors.New("truenas: no app.stats event within 6 s")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	sw.mu.Lock()
	defer sw.mu.Unlock()
	if w.have {
		return w.sample, nil
	}
	if w.err != nil {
		return nil, mapAuthz("app.stats", w.err)
	}
	return nil, errors.New("truenas: app.stats subscription ended before an event")
}

// pumpStats keeps the newest sample of w until its subscription ends.
func (c *Client) pumpStats(w *warmStats) {
	sw := &c.stats
	for ev := range w.sub.C {
		if ev.Kind != EventAdded {
			continue
		}
		s, err := parseStats(ev.Fields)
		if err != nil {
			c.log.Warn("undecodable app.stats event", "err", err)
			continue
		}
		sw.mu.Lock()
		w.sample, w.have = s, true
		if !w.closed {
			w.closed = true
			close(w.first)
		}
		sw.mu.Unlock()
	}
	err := w.sub.Err()
	sw.mu.Lock()
	w.dead, w.err = true, err
	if sw.cur == w {
		sw.cur = nil
	}
	if w.stop != nil {
		w.stop()
	}
	if !w.closed {
		w.closed = true
		close(w.first)
	}
	sw.mu.Unlock()
}

// closeStats ends w's subscription (idle timeout, a failed cold call); the
// pump then retires it.
func (c *Client) closeStats(w *warmStats) {
	c.stats.mu.Lock()
	if c.stats.cur == w {
		c.stats.cur = nil
	}
	c.stats.mu.Unlock()
	w.sub.Close()
}
