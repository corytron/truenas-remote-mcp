package truenas

// Pushed job completion (design §4, D34). The client holds one standing
// core.subscribe("core.get_jobs") per connection (made in setup, so every
// reconnect re-makes it). Each ADDED or CHANGED event carries the full job;
// one in a final state wakes the waiters registered for it. A small cache of
// recent final jobs lets a waiter that registers just after the event still
// see it. The poll in pollJob stays as the fallback.

import (
	"encoding/json"
	"sync"
	"time"
)

// SourceJobs is the standing job subscription. Needs no role: TrueNAS sends
// a session only its own jobs.
const SourceJobs = "core.get_jobs"

const (
	recentFinalMax = 256             // most final jobs kept
	recentFinalAge = 2 * time.Minute // oldest final job kept
)

type jobWaiter struct {
	match func(Job) bool
	ch    chan Job // buffered 1
}

type recentJob struct {
	job Job
	at  time.Time
}

// jobHub is the waiter registry and the recent-final cache.
type jobHub struct {
	mu      sync.Mutex
	waiters map[*jobWaiter]struct{}
	recent  []recentJob
	now     func() time.Time // nil: time.Now
}

func (h *jobHub) clock() time.Time {
	if h.now != nil {
		return h.now()
	}
	return time.Now()
}

func (h *jobHub) pruneLocked(now time.Time) {
	i := 0
	for i < len(h.recent) && now.Sub(h.recent[i].at) > recentFinalAge {
		i++
	}
	if n := len(h.recent) - i; n > recentFinalMax {
		i = len(h.recent) - recentFinalMax
	}
	if i > 0 {
		h.recent = append([]recentJob(nil), h.recent[i:]...)
	}
}

// register adds a waiter for the newest final job match accepts, registered
// before the caller's first poll. A matching recent final job is delivered at
// once. The returned func removes the waiter; call it when done.
func (h *jobHub) register(match func(Job) bool) (<-chan Job, func()) {
	w := &jobWaiter{match: match, ch: make(chan Job, 1)}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pruneLocked(h.clock())
	for i := len(h.recent) - 1; i >= 0; i-- { // newest first
		if match(h.recent[i].job) {
			w.ch <- h.recent[i].job
			break
		}
	}
	if h.waiters == nil {
		h.waiters = map[*jobWaiter]struct{}{}
	}
	h.waiters[w] = struct{}{}
	return w.ch, func() {
		h.mu.Lock()
		delete(h.waiters, w)
		h.mu.Unlock()
	}
}

// publish records a final job and wakes its waiters.
func (h *jobHub) publish(j Job) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.clock()
	h.recent = append(h.recent, recentJob{j, now})
	h.pruneLocked(now)
	for w := range h.waiters {
		if w.match(j) {
			select {
			case w.ch <- j:
			default: // already holds a final job
			}
		}
	}
}

// handleJobEvent reads one core.get_jobs collection_update; only ADDED and
// CHANGED events in a final state matter.
func (c *Client) handleJobEvent(u collectionUpdate) {
	if k := u.kind(); k != EventAdded && k != EventChanged {
		return
	}
	var j Job
	if json.Unmarshal(u.Fields, &j) != nil || j.ID == 0 || !j.Done() {
		return
	}
	c.jobs.publish(j)
}

// JobWaiters is how many job waiters are registered (tests: no leaks).
func (c *Client) JobWaiters() int {
	c.jobs.mu.Lock()
	defer c.jobs.mu.Unlock()
	return len(c.jobs.waiters)
}
