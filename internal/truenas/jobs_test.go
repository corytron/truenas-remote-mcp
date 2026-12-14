package truenas_test

import (
	"context"
	"testing"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/truenas"
	"github.com/corytron/truenas-remote-mcp/test/fake"
)

const farPoll = time.Hour // a poll that never fires within a test

func jobRig(t *testing.T) (*fake.Server, *truenas.Client) {
	t.Helper()
	s := fake.New(fake.Options{Roles: []string{fake.RoleAlertListRead, fake.RoleAppsWrite}})
	t.Cleanup(s.Close)
	s.SetApp("sonarr", "1.0.0")
	c := start(t, s, nil)
	waitSync(t, c)
	eventually(t, "job subscription", func() bool { return s.JobSubscribes() >= 1 })
	return s, c
}

// Completion is seen from the pushed event, far under the poll interval.
func TestWaitJobPushed(t *testing.T) {
	s, c := jobRig(t)
	s.SetJobDuration(150 * time.Millisecond)
	id, err := c.StartControl(context.Background(), "redeploy", "sonarr")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	j, err := c.WaitJob(ctx, id, farPoll)
	if err != nil || j.State != "SUCCESS" {
		t.Fatalf("WaitJob = %+v, %v", j, err)
	}
	if d := time.Since(start); d < 100*time.Millisecond || d > 2*time.Second {
		t.Errorf("waited %v", d)
	}
}

// A job that finished before the wait began is still seen (recent cache),
// by id and by FindControlJob.
func TestWaitJobEventBeforeWait(t *testing.T) {
	s, c := jobRig(t)
	since := time.Now()
	id, err := c.StartControl(context.Background(), "stop", "sonarr")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // the event has arrived
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if j, err := c.WaitJob(ctx, id, farPoll); err != nil || j.State != "SUCCESS" {
		t.Fatalf("WaitJob = %+v, %v", j, err)
	}
	s.SetHideJobs(true) // the poll cannot find it; only the cache can
	j, err := c.FindControlJob(ctx, "stop", "sonarr", since, farPoll)
	if err != nil || j.ID != id || j.State != "SUCCESS" {
		t.Fatalf("FindControlJob = %+v, %v", j, err)
	}
}

// With no events from the NAS the poll still finds the end.
func TestWaitJobPollFallback(t *testing.T) {
	s, c := jobRig(t)
	s.SetJobEvents(false)
	s.SetJobDuration(100 * time.Millisecond)
	id, err := c.StartControl(context.Background(), "start", "sonarr")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	j, err := c.WaitJob(ctx, id, 50*time.Millisecond)
	if err != nil || j.State != "SUCCESS" {
		t.Fatalf("WaitJob = %+v, %v", j, err)
	}
}

// The standing subscription is made again after a reconnect, and pushes
// work on the new session.
func TestJobSubscriptionRemade(t *testing.T) {
	s, c := jobRig(t)
	s.DropConnections()
	eventually(t, "re-subscribed", func() bool { return s.JobSubscribes() >= 2 })
	s.SetJobDuration(100 * time.Millisecond)
	id, err := c.StartControl(context.Background(), "redeploy", "sonarr")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	if j, err := c.WaitJob(ctx, id, farPoll); err != nil || j.State != "SUCCESS" || time.Since(start) > 2*time.Second {
		t.Fatalf("WaitJob = %+v, %v", j, err)
	}
}

// A cancelled wait leaves no waiter behind (run with -race).
func TestWaitJobCancelled(t *testing.T) {
	s, c := jobRig(t)
	s.SetJobOutcome("RUNNING", "")
	id, err := c.StartControl(context.Background(), "redeploy", "sonarr")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if _, err := c.WaitJob(ctx, id, farPoll); err == nil {
		t.Fatal("want ctx error")
	}
	if n := c.JobWaiters(); n != 0 {
		t.Errorf("waiters left = %d", n)
	}
}

// A finished job of another method for the same app never ends a lookup
// (a lost-answer "stop" must not take an earlier "redeploy" as its own).
func TestFindControlJobIgnoresOtherMethod(t *testing.T) {
	s, c := jobRig(t)
	since := time.Now()
	if _, err := c.StartControl(context.Background(), "redeploy", "sonarr"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // the redeploy is final and cached
	s.SetHideJobs(true)                 // only the cache and pushes can answer
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	j, err := c.FindControlJob(ctx, "stop", "sonarr", since, farPoll)
	if err == nil || j.State == "SUCCESS" {
		t.Fatalf("FindControlJob(stop) took another job: %+v, %v", j, err)
	}
}
