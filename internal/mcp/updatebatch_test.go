package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/oauth"
	"github.com/corytron/truenas-remote-mcp/internal/truenas"
)

func batchOf(t *testing.T, m map[string]any) (id string, totals map[string]any) {
	t.Helper()
	id, _ = m["batch_id"].(string)
	totals, _ = m["totals"].(map[string]any)
	if id == "" || totals == nil {
		t.Fatalf("no batch id or totals: %v", m)
	}
	return id, totals
}

func wantTotals(t *testing.T, got map[string]any, done, running, queued, failed, timedOut, refused int) {
	t.Helper()
	want := map[string]int{"done": done, "running": running, "queued": queued, "failed": failed, "timed_out": timedOut, "refused": refused}
	for k, n := range want {
		if got[k] != float64(n) {
			t.Fatalf("totals %v, want %v", got, want)
		}
	}
}

// 25 apps, one at a time: the confirmed call answers at the short wait, and
// get_update_batch shows every app, waits, and returns when the last one ends.
// list_jobs shows only the apps that have started (#145).
func TestUpdateBatchFollow(t *testing.T) {
	r, s := updateRig(t, func(o *Options) { o.UpdateConcurrency, o.UpdateWait = 1, 150*time.Millisecond })
	names := seedImageApps(s, 24)
	s.SetApp("app25", "1.0.0")
	s.OfferUpdate("app25", "1.1.0")
	names = append([]string{"app25"}, names...) // a version update goes first
	s.SetJobDuration(100 * time.Millisecond)
	cs := r.session(t)

	start := time.Now()
	m := structured(t, call(t, cs, "update_app", map[string]any{"names": names, "confirm": true}))
	if el := time.Since(start); el > time.Second {
		t.Fatalf("answered after %v", el)
	}
	id, tot := batchOf(t, m)
	if m["finished"] != false || m["count"] != float64(25) || tot["running"].(float64) > 1 || tot["queued"].(float64) < 15 {
		t.Fatalf("confirmed: %v", m)
	}
	if n, _ := m["note"].(string); !strings.Contains(n, "one at a time") || !strings.Contains(n, "not failures") {
		t.Fatalf("note: %q", n)
	}
	if n := s.CallCount("app.upgrade_summary"); n != 0 {
		t.Fatalf("%d summary calls", n)
	}

	m = structured(t, call(t, cs, "get_update_batch", map[string]any{"batch_id": id}))
	rs := resultsOf(t, m)
	if len(rs) != 25 || m["finished"] != false || m["note"] == nil {
		t.Fatalf("progress: %v", m)
	}
	for i, res := range rs {
		if res["name"] != names[i] {
			t.Fatalf("result %d is %v, want %s", i, res["name"], names[i])
		}
	}
	jobs := structured(t, call(t, cs, "list_jobs", map[string]any{"limit": 100}))
	if n := jobs["count"].(float64); n >= 25 {
		t.Fatalf("list_jobs shows %v jobs while apps are queued", n)
	}

	start = time.Now()
	m = structured(t, call(t, cs, "get_update_batch", map[string]any{"wait_s": 30})) // no id: the newest
	if el := time.Since(start); el > 15*time.Second {
		t.Fatalf("did not return early: %v", el)
	}
	got, tot := batchOf(t, m)
	if got != id || m["finished"] != true || m["ended"] == nil || m["note"] != nil || len(m["in_progress"].([]any)) != 0 {
		t.Fatalf("end: %v", m)
	}
	wantTotals(t, tot, 25, 0, 0, 0, 0, 0)
	if n := s.MaxJobsInFlight(); n != 1 {
		t.Fatalf("%d jobs at once", n)
	}
}

// The running app shows TrueNAS's own progress, and wait_s ends on time when
// the batch does not.
func TestUpdateBatchProgressAndWait(t *testing.T) {
	r, s := updateRig(t, func(o *Options) { o.UpdateConcurrency, o.UpdateWait = 1, 200*time.Millisecond })
	s.SetJobOutcome("RUNNING", "")
	s.SetJobProgress(50, "Pulling images")
	cs := r.session(t)
	id, tot := batchOf(t, structured(t, call(t, cs, "update_app", map[string]any{"names": []string{"nextcloud", "nope", "immich"}, "confirm": true})))
	wantTotals(t, tot, 0, 1, 1, 0, 0, 1)
	start := time.Now()
	m := structured(t, call(t, cs, "get_update_batch", map[string]any{"batch_id": id, "wait_s": 1}))
	if el := time.Since(start); el < time.Second || el > 4*time.Second {
		t.Fatalf("waited %v", el)
	}
	ip := m["in_progress"].([]any)
	if len(ip) != 1 {
		t.Fatalf("in progress: %v", m)
	}
	if a := ip[0].(map[string]any); a["name"] != "nextcloud" || a["percent"] != float64(50) || a["progress"] != "Pulling images" || a["job_id"] != float64(1) {
		t.Fatalf("in progress: %v", a)
	}
}

func TestUpdateBatchFailedAndTimedOut(t *testing.T) {
	r, s := updateRig(t, func(o *Options) { o.UpdateTimeout = 200 * time.Millisecond })
	cs := r.session(t)
	s.SetJobOutcome("FAILED", "image pull failed")
	m := structured(t, call(t, cs, "update_app", map[string]any{"names": []string{"nextcloud", "plex"}, "confirm": true}))
	id, tot := batchOf(t, m)
	wantTotals(t, tot, 0, 0, 0, 1, 0, 1)
	if m["finished"] != true || m["note"] != nil {
		t.Fatalf("confirmed: %v", m)
	}
	m = structured(t, call(t, cs, "get_update_batch", map[string]any{"batch_id": id}))
	rs := resultsOf(t, m)
	if m["finished"] != true || rs[0]["state"] != StateFailed || rs[0]["error"] != "image pull failed" || rs[1]["error"] != CodeNoUpdate {
		t.Fatalf("batch: %v", m)
	}
	s.SetJobOutcome("RUNNING", "")
	_, tot = batchOf(t, structured(t, call(t, cs, "update_app", map[string]any{"name": "immich", "confirm": true})))
	wantTotals(t, tot, 0, 0, 0, 0, 1, 0)
}

// A batch is visible only to the client that started it, and when every app
// was refused there is none.
func TestUpdateBatchUnknownOrForeign(t *testing.T) {
	r, _ := updateRig(t, nil)
	cs := r.session(t)
	code := func(in map[string]any) string { return toolErrCode(t, call(t, cs, "get_update_batch", in)) }
	if c := code(nil); c != CodeUnknownBatch {
		t.Fatalf("no batch yet: %s", c)
	}
	m := structured(t, call(t, cs, "update_app", map[string]any{"name": "plex", "confirm": true}))
	if m["batch_id"] != nil || m["finished"] != true {
		t.Fatalf("all refused: %v", m)
	}
	id, _ := batchOf(t, structured(t, call(t, cs, "update_app", map[string]any{"name": "immich", "confirm": true})))
	if c := code(map[string]any{"batch_id": "0123456789abcdef"}); c != CodeUnknownBatch {
		t.Fatalf("unknown id: %s", c)
	}

	h := sha256.Sum256([]byte("tok-other"))
	if err := r.auth.store.PutGrant("code2", oauth.Family{ID: "fam2"}, oauth.RefreshRecord{Hash: "rother", FamilyID: "fam2"},
		oauth.AccessRecord{Hash: hex.EncodeToString(h[:]), FamilyID: "fam2", ClientID: "other", Audience: resource,
			Scope: updateScopes, Expires: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	r.good = "tok-other"
	cs = r.session(t)
	for _, in := range []map[string]any{{"batch_id": id}, nil} {
		if c := code(in); c != CodeUnknownBatch {
			t.Fatalf("foreign batch %v: %s", in, c)
		}
	}
}

// latest_version null: app.upgrade goes out with the name alone, so TrueNAS
// picks the newest version; never with an empty app_version.
func TestUpdateAppNullLatestVersion(t *testing.T) {
	r, s := updateRig(t, nil)
	s.ClearLatestVersion("nextcloud")
	cs := r.session(t)
	p := firstOf(t, call(t, cs, "update_app", map[string]any{"name": "nextcloud"}))
	if p["error"] != nil || p["kind"] != "version" || p["from"] != "1.0.0" || p["to"] != nil {
		t.Fatalf("preview: %v", p)
	}
	out := firstOf(t, call(t, cs, "update_app", map[string]any{"name": "nextcloud", "confirm": true}))
	w := s.Writes()
	if out["state"] != StateSuccess || len(w) != 1 || w[0].Method != "app.upgrade" || len(w[0].Params) != 1 || string(w[0].Params[0]) != `"nextcloud"` {
		t.Fatalf("out %v, writes %+v", out, w)
	}
}

// The texts say how many apps really update at once.
func TestUpdateDescriptionStatesPace(t *testing.T) {
	for n, want := range map[int]string{0: "Apps update one at a time", 1: "Apps update one at a time", 4: "Apps update up to 4 at a time"} {
		r, _ := updateRig(t, func(o *Options) { o.UpdateConcurrency = n })
		res, err := r.session(t).ListTools(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, tl := range res.Tools {
			if tl.Name == "update_app" && (!strings.Contains(tl.Description, want) || strings.Contains(tl.Description, "parallel")) {
				t.Errorf("concurrency %d: %s", n, tl.Description)
			}
		}
	}
}

// Only the last batches are kept, but never at the cost of one still going.
func TestUpdateBatchesBounded(t *testing.T) {
	var s updateBatches
	mk := func(pending bool) *updateBatch {
		b := newUpdateBatch("c", []UpdateResult{{Name: "app-a"}}, []bool{true})
		if !pending {
			b.finish(0, UpdateResult{Name: "app-a", State: StateSuccess})
		}
		s.add(b)
		return b
	}
	going, first := mk(true), mk(false)
	var last *updateBatch
	for range keptBatches + 5 {
		last = mk(false)
	}
	if len(s.list) != keptBatches || s.find("c", going.id) != going || s.find("c", first.id) != nil || s.find("c", "") != last {
		t.Fatalf("wrong batches kept (%d)", len(s.list))
	}
}

// The shipped defaults (design §5): the job wait outlasts TrueNAS's own
// 20-minute compose limit, and a confirmed call answers after 20 s.
func TestUpdaterDefaults(t *testing.T) {
	u := newUpdater(Options{}, newAppLocks())
	if u.timeout != 25*time.Minute || u.wait != 20*time.Second || cap(u.sem) != 1 {
		t.Fatalf("timeout %v, wait %v, at once %d", u.timeout, u.wait, cap(u.sem))
	}
}

func TestBatchWaitCap(t *testing.T) {
	for in, want := range map[int]time.Duration{-1: 0, 0: 0, 7: 7 * time.Second, 50: 50 * time.Second, 51: 50 * time.Second, math.MaxInt: 50 * time.Second} {
		if got := batchWait(in); got != want {
			t.Errorf("wait_s %d: %v, want %v", in, got, want)
		}
	}
	if batchWait(math.MaxInt)+progressWait >= ToolDeadline {
		t.Errorf("the longest wait does not fit the tool deadline of %v", ToolDeadline)
	}
}

// At concurrency 1 the second app does not start while the first one's job
// still runs, short of the timeout.
func TestUpdateOneAtATimeHoldsSlot(t *testing.T) {
	r, s := updateRig(t, func(o *Options) {
		o.UpdateConcurrency, o.UpdateWait, o.UpdateTimeout = 1, 50*time.Millisecond, time.Minute
	})
	s.SetJobOutcome("RUNNING", "")
	cs := r.session(t)
	call(t, cs, "update_app", map[string]any{"names": []string{"nextcloud", "immich"}, "confirm": true})
	m := structured(t, call(t, cs, "get_update_batch", map[string]any{"wait_s": 1}))
	_, tot := batchOf(t, m)
	wantTotals(t, tot, 0, 1, 1, 0, 0, 0)
	if w := s.Writes(); m["finished"] != false || len(w) != 1 || string(w[0].Params[0]) != `"nextcloud"` {
		t.Fatalf("batch %v, writes %+v", m, w)
	}
}

// deadlineUpdater records whether the progress read is bounded.
type deadlineUpdater struct {
	Updater
	left chan time.Duration
}

func (d deadlineUpdater) JobsByID(ctx context.Context, _ []int64) ([]truenas.JobInfo, error) {
	dl, ok := ctx.Deadline()
	if !ok {
		d.left <- -1
	} else {
		d.left <- time.Until(dl)
	}
	return nil, ctx.Err()
}

// The progress read outlives the request, but not without bound.
func TestUpdateBatchProgressReadBounded(t *testing.T) {
	d := deadlineUpdater{left: make(chan time.Duration, 1)}
	u := newUpdater(Options{Updater: d, Log: slog.New(slog.DiscardHandler)}, newAppLocks())
	b := newUpdateBatch("c", []UpdateResult{{Name: "app-a"}}, []bool{true})
	b.running(0)
	b.job(0, 1)
	u.progress(context.Background(), b)
	if left := <-d.left; left <= 0 || left > progressReadLimit {
		t.Fatalf("deadline in %v", left)
	}
}
