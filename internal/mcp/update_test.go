package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/truenas"
	"github.com/corytron/truenas-remote-mcp/test/fake"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

const updateScopes = "truenas:read truenas:apps:update offline_access"

// updateRig is the /mcp surface over a real truenas.Client talking to the
// fake, with app updates on (D27).
func updateRig(t *testing.T, mod func(*Options)) (*rig, *fake.Server) {
	t.Helper()
	s := fake.New(fake.Options{Roles: []string{fake.RoleAlertListRead, fake.RoleAppsWrite}})
	t.Cleanup(s.Close)
	s.SetApp("nextcloud", "1.0.0")
	s.OfferUpdate("nextcloud", "1.1.0")
	s.SetApp("immich", "2.0.0")
	s.OfferImageUpdate("immich")
	s.SetApp("plex", "3.0.0")
	c, err := truenas.New(truenas.Config{URL: s.URL(), Username: s.Username(), APIKey: s.APIKey(), Fingerprint: s.Fingerprint(),
		RequestTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = c.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	deadline := time.Now().Add(5 * time.Second)
	for _, _, st := c.Snapshot(); !st.Live(); _, _, st = c.Snapshot() {
		if time.Now().After(deadline) {
			t.Fatal("client never synced with the fake")
		}
		time.Sleep(5 * time.Millisecond)
	}
	r := newRig(t, c, newStore(t), func(o *Options) {
		o.Updater, o.JobPoll, o.ResponseWait, o.UpdateWait, o.UpdateTimeout = c, 10*time.Millisecond, 5*time.Second, 5*time.Second, 5*time.Second
		if mod != nil {
			mod(o)
		}
	})
	r.good = r.auth.tokenScope(t, "upd", resource, time.Hour, updateScopes)
	return r, s
}

func toolErrCode(t *testing.T, res *sdk.CallToolResult) string {
	t.Helper()
	if !res.IsError {
		t.Fatalf("expected a tool error, got %v", res.StructuredContent)
	}
	var e struct{ Error struct{ Code string } }
	if err := json.Unmarshal([]byte(text(res)), &e); err != nil {
		t.Fatalf("error text %q: %v", text(res), err)
	}
	return e.Error.Code
}

// firstOf is the first result of a batch output.
func firstOf(t *testing.T, res *sdk.CallToolResult) map[string]any {
	t.Helper()
	rs, _ := structured(t, res)["results"].([]any)
	if len(rs) == 0 {
		t.Fatalf("no results: %v", res.StructuredContent)
	}
	return rs[0].(map[string]any)
}

// itemErr is the error code of a call: the whole call's, or the first result's.
func itemErr(t *testing.T, res *sdk.CallToolResult) string {
	t.Helper()
	if res.IsError {
		return toolErrCode(t, res)
	}
	e, _ := firstOf(t, res)["error"].(string)
	if e == "" {
		t.Fatalf("no error: %v", res.StructuredContent)
	}
	return e
}

func TestUpdateAppListedOnlyWhenEnabled(t *testing.T) {
	names := func(cs *sdk.ClientSession) map[string]*sdk.Tool {
		res, err := cs.ListTools(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]*sdk.Tool{}
		for _, tl := range res.Tools {
			m[tl.Name] = tl
		}
		return m
	}
	off := newRig(t, &stubSource{st: live()}, newStore(t), nil)
	if _, ok := names(off.session(t))["update_app"]; ok {
		t.Fatal("update_app listed while disabled")
	}
	on, _ := updateRig(t, nil)
	tl, ok := names(on.session(t))["update_app"]
	if !ok {
		t.Fatal("update_app not listed while enabled")
	}
	a := tl.Annotations
	if a.ReadOnlyHint || a.IdempotentHint || a.DestructiveHint == nil || !*a.DestructiveHint {
		t.Fatalf("annotations: %+v", a)
	}
	if !strings.Contains(tl.Description, "preview") || !strings.Contains(tl.Description, "asked") {
		t.Fatalf("description lacks the rules: %s", tl.Description)
	}
}

func TestUpdateAppScope(t *testing.T) {
	r, s := updateRig(t, nil)
	r.good = r.auth.tokenScope(t, "ro", resource, time.Hour, "truenas:read offline_access")
	res := call(t, r.session(t), "update_app", map[string]any{"name": "nextcloud", "confirm": true})
	if c := toolErrCode(t, res); c != CodeInsufficientScope {
		t.Fatalf("code %s", c)
	}
	if len(s.Writes()) != 0 {
		t.Fatal("a write was sent without the scope")
	}
}

func TestUpdateAppRefusesUnknownOrCurrent(t *testing.T) {
	r, s := updateRig(t, nil)
	cs := r.session(t)
	for name, want := range map[string]string{
		"nope": CodeUnknownApp, "Nextcloud": CodeUnknownApp, "nextcloud ": CodeUnknownApp, "searx.*": CodeUnknownApp,
		"../nextcloud": CodeUnknownApp, "": CodeInvalidInput, "plex": CodeNoUpdate,
	} {
		if c := itemErr(t, call(t, cs, "update_app", map[string]any{"name": name, "confirm": true})); c != want {
			t.Errorf("%q: code %s, want %s", name, c, want)
		}
	}
	if len(s.Writes()) != 0 {
		t.Fatalf("writes sent: %v", s.Writes())
	}
}

func TestUpdateAppPreviewThenConfirm(t *testing.T) {
	r, s := updateRig(t, nil)
	cs := r.session(t)
	quick := structured(t, call(t, cs, "update_app", map[string]any{"name": "nextcloud"}))
	if q := quick["results"].([]any)[0].(map[string]any); q["from"] != "1.0.0" || q["to"] != "1.1.0" || q["summary"] != nil || quick["batch_id"] != nil || quick["finished"] != nil {
		t.Fatalf("quick preview: %v", quick)
	}
	if n := s.CallCount("app.upgrade_summary"); n != 0 {
		t.Fatalf("quick preview made %d summary calls", n)
	}
	top := structured(t, call(t, cs, "update_app", map[string]any{"name": "nextcloud", "changelog": true}))
	p, _ := top["results"].([]any)[0].(map[string]any)
	if top["confirmed"] != false || top["count"] != float64(1) {
		t.Fatalf("top: %v", top)
	}
	sum, _ := p["summary"].(map[string]any)
	if p["from"] != "1.0.0" || p["to"] != "1.1.0" || p["kind"] != "version" || p["state"] != nil ||
		sum == nil || !strings.Contains(sum["changelog"].(string), "Fixes") {
		t.Fatalf("preview: %v", p)
	}
	if len(s.Writes()) != 0 {
		t.Fatal("preview wrote")
	}
	before := s.CallCount("app.upgrade_summary")
	out := firstOf(t, call(t, cs, "update_app", map[string]any{"name": "nextcloud", "confirm": true, "changelog": true}))
	if out["state"] != StateSuccess || out["to"] != "1.1.0" || out["summary"] != nil {
		t.Fatalf("confirm: %v", out)
	}
	if n := s.CallCount("app.upgrade_summary"); before != 1 || n != before {
		t.Fatalf("summary calls: %d before the confirmed call, %d after", before, n)
	}
	w := s.Writes()
	if len(w) != 1 || w[0].Method != "app.upgrade" || string(w[0].Params[0]) != `"nextcloud"` || string(w[0].Params[1]) != `{"app_version":"1.1.0"}` {
		t.Fatalf("writes: %+v", w)
	}
	// The update is applied: the app no longer has one.
	if c := itemErr(t, call(t, cs, "update_app", map[string]any{"name": "nextcloud"})); c != CodeNoUpdate {
		t.Fatalf("after update: %s", c)
	}
}

func TestUpdateAppImage(t *testing.T) {
	r, s := updateRig(t, nil)
	cs := r.session(t)
	p := firstOf(t, call(t, cs, "update_app", map[string]any{"name": "immich"}))
	if p["kind"] != "image" || p["from"] != "2.0.0" || p["to"] != "2.0.0" || p["summary"] != nil {
		t.Fatalf("preview: %v", p)
	}
	out := firstOf(t, call(t, cs, "update_app", map[string]any{"name": "immich", "confirm": true}))
	w := s.Writes()
	if out["state"] != StateSuccess || len(w) != 1 || w[0].Method != "app.pull_images" || string(w[0].Params[1]) != `{"redeploy":true}` {
		t.Fatalf("out %v writes %+v", out, w)
	}
}

func TestUpdateAppJobFailed(t *testing.T) {
	r, s := updateRig(t, nil)
	s.SetJobOutcome("FAILED", "image pull failed")
	out := firstOf(t, call(t, r.session(t), "update_app", map[string]any{"name": "nextcloud", "confirm": true}))
	if out["state"] != StateFailed || out["error"] != "image pull failed" {
		t.Fatalf("out: %v", out)
	}
}

func TestUpdateAppTimeout(t *testing.T) {
	r, s := updateRig(t, func(o *Options) { o.UpdateTimeout = 100 * time.Millisecond })
	s.SetJobOutcome("RUNNING", "")
	out := firstOf(t, call(t, r.session(t), "update_app", map[string]any{"name": "nextcloud", "confirm": true}))
	if out["state"] != StateTimeout {
		t.Fatalf("out: %v", out)
	}
}

func TestUpdateAppBusy(t *testing.T) {
	r, s := updateRig(t, func(o *Options) { o.UpdateTimeout, o.UpdateWait = 400*time.Millisecond, 50*time.Millisecond })
	s.SetJobOutcome("RUNNING", "")
	cs := r.session(t)
	out := firstOf(t, call(t, cs, "update_app", map[string]any{"name": "nextcloud", "confirm": true}))
	if out["state"] != StateRunning {
		t.Fatalf("first: %v", out)
	}
	// The job still runs on the NAS: a second update of that app is refused,
	// another app is not.
	if c := itemErr(t, call(t, cs, "update_app", map[string]any{"name": "nextcloud", "confirm": true})); c != CodeBusy {
		t.Fatalf("second: %s", c)
	}
	// A preview is still allowed while busy.
	firstOf(t, call(t, cs, "update_app", map[string]any{"name": "immich"}))
	// Once the first wait ends, updates are possible again.
	time.Sleep(600 * time.Millisecond)
	s.SetJobOutcome("SUCCESS", "")
	if out := firstOf(t, call(t, cs, "update_app", map[string]any{"name": "nextcloud", "confirm": true})); out["state"] != StateSuccess {
		t.Fatalf("after: %v", out)
	}
}

// A lost reply to the start (the job may be running): the lock is kept, the
// call answers RUNNING by its deadline, and the job is found by method and app.
func TestUpdateAppLostStartReply(t *testing.T) {
	r, s := controlRig(t, "", func(o *Options) { o.UpdateWait = 300 * time.Millisecond })
	s.SetDropWriteReply(true) // the client's 2 s request timeout fires
	cs := r.session(t)
	out := firstOf(t, call(t, cs, "update_app", map[string]any{"name": "nextcloud", "confirm": true}))
	if out["state"] != StateRunning {
		t.Fatalf("first: %v", out)
	}
	if c := itemErr(t, call(t, cs, "control_app", map[string]any{"name": "nextcloud", "action": "redeploy", "confirm": true})); c != CodeBusy {
		t.Fatalf("lock released after a lost reply: %s", c)
	}
	// FindJob resolves it (the fake applied the update), then the lock is free.
	deadline := time.Now().Add(5 * time.Second)
	for {
		res := call(t, cs, "update_app", map[string]any{"name": "nextcloud"})
		if firstOf(t, res)["error"] == CodeNoUpdate {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("update never resolved")
		}
		time.Sleep(50 * time.Millisecond)
	}
	s.SetDropWriteReply(false)
	for time.Now().Before(deadline) {
		res := call(t, cs, "control_app", map[string]any{"name": "nextcloud", "action": "redeploy", "confirm": true})
		if out := firstOf(t, res); out["error"] != CodeBusy {
			if out["state"] != StateSuccess {
				t.Fatalf("after: %v", out)
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("lock never released")
}

func TestUpdateAppJobNotFound(t *testing.T) {
	r, s := updateRig(t, nil)
	s.SetHideJobs(true)
	out := firstOf(t, call(t, r.session(t), "update_app", map[string]any{"name": "nextcloud", "confirm": true}))
	if out["state"] != StateFailed || out["error"] != "job not found" {
		t.Fatalf("out: %v", out)
	}
}

func TestUpdateAppRefusedByNAS(t *testing.T) {
	r, s := updateRig(t, nil)
	s.SetRoles(fake.RoleAlertListRead, fake.RoleAppsRead) // no APPS_WRITE
	out := firstOf(t, call(t, r.session(t), "update_app", map[string]any{"name": "immich", "confirm": true}))
	if out["state"] != StateFailed || out["error"] != "TrueNAS refused to start the update" {
		t.Fatalf("out: %v", out)
	}
}

// The reply deadline counts from the start of the call, including slow reads.
func TestUpdateAppDeadlineFromStart(t *testing.T) {
	r, s := updateRig(t, func(o *Options) { o.UpdateWait = 300 * time.Millisecond })
	s.SetJobOutcome("RUNNING", "")
	s.SetLatency(120 * time.Millisecond) // app.query and the start each take 120 ms
	start := time.Now()
	out := firstOf(t, call(t, r.session(t), "update_app", map[string]any{"name": "nextcloud", "confirm": true}))
	if el := time.Since(start); out["state"] != StateRunning || el > 450*time.Millisecond {
		t.Fatalf("state %v after %v", out["state"], el)
	}
	s.SetLatency(0)
}
