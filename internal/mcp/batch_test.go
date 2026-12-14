package mcp

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/corytron/truenas-remote-mcp/test/fake"
)

// lockedBuf is a log sink safe for the background goroutines.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// seedImageApps adds n apps app1..appN with an image update pending.
func seedImageApps(s *fake.Server, n int) []string {
	var names []string
	for i := 1; i <= n; i++ {
		name := fmt.Sprintf("app%d", i)
		s.SetApp(name, "1.0.0")
		s.OfferImageUpdate(name)
		names = append(names, name)
	}
	return names
}

func resultsOf(t *testing.T, m map[string]any) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, r := range m["results"].([]any) {
		out = append(out, r.(map[string]any))
	}
	return out
}

func TestUpdateAppBatchPreviewMixedErrors(t *testing.T) {
	r, s := updateRig(t, nil)
	cs := r.session(t)
	m := structured(t, call(t, cs, "update_app", map[string]any{"names": []string{"nextcloud", "nope", "immich", "plex", "nextcloud"}}))
	rs := resultsOf(t, m)
	if m["confirmed"] != false || m["count"] != float64(4) || len(rs) != 4 {
		t.Fatalf("top: %v", m)
	}
	want := []struct{ name, err string }{{"nextcloud", ""}, {"nope", CodeUnknownApp}, {"immich", ""}, {"plex", CodeNoUpdate}}
	for i, w := range want {
		e, _ := rs[i]["error"].(string)
		if rs[i]["name"] != w.name || e != w.err {
			t.Errorf("result %d: %v, want %v", i, rs[i], w)
		}
	}
	if rs[0]["kind"] != "version" || rs[2]["kind"] != "image" || rs[1]["from"] != nil {
		t.Fatalf("results: %v", rs)
	}
	golden(t, "update_app_batch_preview", m)
	// name together with names is merged, in order, without repeats.
	m = structured(t, call(t, cs, "update_app", map[string]any{"name": "immich", "names": []string{"nextcloud", "immich"}}))
	if rs := resultsOf(t, m); len(rs) != 2 || rs[0]["name"] != "immich" || rs[1]["name"] != "nextcloud" {
		t.Fatalf("merged: %v", m)
	}
	if len(s.Writes()) != 0 {
		t.Fatal("preview wrote")
	}
	// Whole-call errors: an empty list, too many names.
	if c := toolErrCode(t, call(t, cs, "update_app", map[string]any{"names": []string{}})); c != CodeInvalidInput {
		t.Fatalf("empty: %s", c)
	}
	many := make([]string, 26)
	for i := range many {
		many[i] = fmt.Sprintf("a%d", i)
	}
	if c := toolErrCode(t, call(t, cs, "update_app", map[string]any{"names": many})); c != CodeInvalidInput {
		t.Fatalf("26 names: %s", c)
	}
}

func TestControlAppBatchPreviewMixedErrors(t *testing.T) {
	r, s := controlRig(t, "", nil)
	cs := r.session(t)
	m := structured(t, call(t, cs, "control_app", map[string]any{"names": []string{"jellyfin", "mcp", "adguard", "nope", "nextcloud"}, "action": "stop"}))
	rs := resultsOf(t, m)
	want := []string{"", CodeOwnApp, CodeWrongState, CodeUnknownApp, ""}
	if m["count"] != float64(5) || len(rs) != 5 {
		t.Fatalf("top: %v", m)
	}
	for i, w := range want {
		if e, _ := rs[i]["error"].(string); e != w {
			t.Errorf("result %d: %v, want error %q", i, rs[i], w)
		}
	}
	golden(t, "control_app_batch_preview", m)
	if len(s.Writes()) != 0 {
		t.Fatal("preview wrote")
	}
}

// Confirmed apps run at the same time, never more than the cap; the others
// wait for a slot. Every app logs its start and finish with the client.
func TestUpdateAppBatchParallelUnderCap(t *testing.T) {
	logs := &lockedBuf{}
	r, s := updateRig(t, func(o *Options) {
		o.UpdateConcurrency = 3
		o.Log = slog.New(slog.NewTextHandler(logs, nil))
	})
	names := seedImageApps(s, 6)
	s.SetJobDuration(300 * time.Millisecond)
	m := structured(t, call(t, r.session(t), "update_app", map[string]any{"names": names, "confirm": true}))
	for _, res := range resultsOf(t, m) {
		if res["state"] != StateSuccess {
			t.Fatalf("result: %v", res)
		}
	}
	if got := s.MaxJobsInFlight(); got != 3 {
		t.Fatalf("most jobs at once: %d, want exactly the cap of 3", got)
	}
	l := logs.String()
	if n := strings.Count(l, "app update started"); n != 6 {
		t.Fatalf("%d start logs:\n%s", n, l)
	}
	if n := strings.Count(l, "app update finished"); n != 6 || strings.Count(l, "client=c") < 12 {
		t.Fatalf("%d finish logs:\n%s", n, l)
	}
}

func TestControlAppBatchParallelUnderCap(t *testing.T) {
	r, s := controlRig(t, "", func(o *Options) { o.ControlConcurrency = 2 })
	names := seedImageApps(s, 5)
	s.SetJobDuration(200 * time.Millisecond)
	m := structured(t, call(t, r.session(t), "control_app", map[string]any{"names": names, "action": "redeploy", "confirm": true}))
	for _, res := range resultsOf(t, m) {
		if res["state"] != StateSuccess {
			t.Fatalf("result: %v", res)
		}
	}
	if got := s.MaxJobsInFlight(); got != 2 {
		t.Fatalf("most jobs at once: %d, want exactly the cap of 2", got)
	}
}

// The deadline covers the batch: apps with a job on the NAS report RUNNING,
// apps with no slot QUEUED, and all of them finish in the background and free
// their locks.
func TestBatchDeadlineRunningAndQueued(t *testing.T) {
	r, s := controlRig(t, "", func(o *Options) { o.UpdateConcurrency, o.ResponseWait = 2, 150*time.Millisecond })
	names := seedImageApps(s, 4)
	s.SetJobDuration(500 * time.Millisecond)
	cs := r.session(t)
	start := time.Now()
	m := structured(t, call(t, cs, "update_app", map[string]any{"names": names, "confirm": true}))
	if el := time.Since(start); el > 450*time.Millisecond {
		t.Fatalf("answered after %v", el)
	}
	var got []string
	for _, res := range resultsOf(t, m) {
		got = append(got, res["state"].(string))
	}
	if strings.Join(got, " ") != "RUNNING RUNNING QUEUED QUEUED" {
		t.Fatalf("states: %v", got)
	}
	// Still locked: another tool is told busy for these apps only.
	if c := itemErr(t, call(t, cs, "control_app", map[string]any{"name": "app4", "action": "redeploy", "confirm": true})); c != CodeBusy {
		t.Fatalf("queued app not locked: %s", c)
	}
	// The queued apps start by themselves and everything ends.
	deadline := time.Now().Add(5 * time.Second)
	for len(s.Writes()) < 4 || s.JobsInFlight() > 0 {
		if time.Now().After(deadline) {
			t.Fatalf("background work never finished: %d writes", len(s.Writes()))
		}
		time.Sleep(20 * time.Millisecond)
	}
	if max := s.MaxJobsInFlight(); max != 2 {
		t.Fatalf("most jobs at once: %d, cap 2", max)
	}
	for _, n := range names {
		for {
			res := firstOf(t, call(t, cs, "control_app", map[string]any{"name": n, "action": "redeploy", "confirm": true}))
			if res["error"] != CodeBusy {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s never unlocked", n)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}
