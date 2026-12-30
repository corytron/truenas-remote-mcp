package mcp

// Batches (design §5, D33): update_app and control_app take a list of apps
// and run them at the same time, under per-app locks shared by both tools
// and a cap on how many run at once.

import (
	"context"
	"sync"
	"sync/atomic"
)

// MaxBatch is the most apps one call takes.
const MaxBatch = 25

// Default and allowed concurrency (design §7, D33; updates 1 since #145).
const (
	DefaultUpdateConcurrency  = 1
	DefaultControlConcurrency = 8
	MaxConcurrency            = 16
)

// CodeInvalidInput is a whole-call error for a bad name list.
const CodeInvalidInput = "invalid_input"

// Per-app results that are not final (design §5).
const StateQueued = "QUEUED"

// appLocks is the per-app lock registry shared by update_app and
// control_app: an app with a job in flight is busy, and only that app.
type appLocks struct {
	mu   sync.Mutex
	held map[string]bool
}

func newAppLocks() *appLocks { return &appLocks{held: map[string]bool{}} }

func (l *appLocks) tryLock(app string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.held[app] {
		return false
	}
	l.held[app] = true
	return true
}

func (l *appLocks) unlock(app string) {
	l.mu.Lock()
	delete(l.held, app)
	l.mu.Unlock()
}

// batchNames merges name and names into one list, de-duplicated in order.
func batchNames(name string, names []string) ([]string, *toolError) {
	var in []string
	if name != "" {
		in = append(in, name)
	}
	in = append(in, names...)
	seen := map[string]bool{}
	out := in[:0:0]
	for _, n := range in {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil, &toolError{CodeInvalidInput, "names must list at least one app"}
	}
	if len(out) > MaxBatch {
		return nil, &toolError{CodeInvalidInput, "names takes at most 25 apps per call"}
	}
	return out, nil
}

// batchJob is one confirmed app: run does the job (it logs its own start
// and finish) and returns the finished result.
type batchJob[R any] struct {
	app        string
	run        func(ctx context.Context) R
	unfinished func(state string) R // the result for QUEUED or RUNNING
	busy       R                    // the result when the app's lock is taken
	started    atomic.Bool
	done       chan R
}

// startBatch starts every job whose app lock it can take, at most cap(sem) at
// a time, in the background and independent of ctx's end, and reports which
// ones it took. Each holds its lock until it is done.
func startBatch[R any](ctx context.Context, locks *appLocks, sem chan struct{}, jobs []*batchJob[R]) []bool {
	live := make([]bool, len(jobs))
	bg := context.WithoutCancel(ctx)
	var queue []*batchJob[R]
	for i, j := range jobs {
		if !locks.tryLock(j.app) {
			continue
		}
		live[i] = true
		j.done = make(chan R, 1)
		queue = append(queue, j)
	}
	// One dispatcher takes the slots in order, so the apps start in the order
	// asked; the wait for a slot is not tied to the request.
	go func() {
		for _, j := range queue {
			sem <- struct{}{}
			j.started.Store(true)
			go func() {
				defer locks.unlock(j.app)
				defer func() { <-sem }()
				j.done <- j.run(bg)
			}()
		}
	}()
	return live
}

// runBatch is startBatch plus the wait: it returns one result per job in
// order, when every job is done or wait is over (ctx done). Jobs still going
// are reported RUNNING, or QUEUED if they never got a slot, and carry on.
func runBatch[R any](ctx, wait context.Context, locks *appLocks, sem chan struct{}, jobs []*batchJob[R]) []R {
	results := make([]R, len(jobs))
	live := startBatch(ctx, locks, sem, jobs)
	for i, j := range jobs {
		if !live[i] {
			results[i] = j.busy
			continue
		}
		select {
		case results[i] = <-j.done:
			continue
		case <-wait.Done():
		}
		select {
		case results[i] = <-j.done:
		default:
			if j.started.Load() {
				results[i] = j.unfinished(StateRunning)
			} else {
				results[i] = j.unfinished(StateQueued)
			}
		}
	}
	return results
}
