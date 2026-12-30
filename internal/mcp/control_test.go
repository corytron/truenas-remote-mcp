package mcp

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/corytron/truenas-remote-mcp/test/fake"
)

const controlScopes = "truenas:read truenas:apps:control truenas:apps:update offline_access"

// controlRig is updateRig with app control on, the placeholder apps of the
// log tests (nextcloud and jellyfin RUNNING, adguard STOPPED, mcp the own
// app), and a token holding the control and update scopes.
func controlRig(t *testing.T, self string, mod func(*Options)) (*rig, *fake.Server) {
	t.Helper()
	r, s := updateRig(t, func(o *Options) {
		o.Control, o.SelfApp = o.Updater.(Controller), self
		if mod != nil {
			mod(o)
		}
	})
	s.SeedLogApps()
	s.OfferUpdate("nextcloud", "1.1.0")
	s.SetApp("immich", "2.0.0")
	s.OfferImageUpdate("immich")
	r.good = r.auth.tokenScope(t, "ctl", resource, time.Hour, controlScopes)
	return r, s
}

func TestControlAppListedOnlyWhenEnabled(t *testing.T) {
	list := func(r *rig) map[string]string {
		res, err := r.session(t).ListTools(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]string{}
		for _, tl := range res.Tools {
			m[tl.Name] = tl.Description
			if tl.Name == "control_app" {
				a := tl.Annotations
				if a.ReadOnlyHint || a.IdempotentHint || a.DestructiveHint == nil || !*a.DestructiveHint {
					t.Fatalf("annotations: %+v", a)
				}
			}
		}
		return m
	}
	off, _ := updateRig(t, nil)
	if _, ok := list(off)["control_app"]; ok {
		t.Fatal("control_app listed while disabled")
	}
	on, _ := controlRig(t, "", nil)
	d, ok := list(on)["control_app"]
	if !ok {
		t.Fatal("control_app not listed while enabled")
	}
	for _, w := range []string{"preview", "named", "scheduled routine", "own_app", "busy"} {
		if !strings.Contains(d, w) {
			t.Fatalf("description lacks %q: %s", w, d)
		}
	}
}

func TestControlAppScope(t *testing.T) {
	r, s := controlRig(t, "", nil)
	r.good = r.auth.tokenScope(t, "ro", resource, time.Hour, "truenas:read truenas:apps:update offline_access")
	res := call(t, r.session(t), "control_app", map[string]any{"name": "jellyfin", "action": "stop", "confirm": true})
	if c := toolErrCode(t, res); c != CodeInsufficientScope {
		t.Fatalf("code %s", c)
	}
	if len(s.Writes()) != 0 {
		t.Fatal("a write was sent without the scope")
	}
}

func TestControlAppErrors(t *testing.T) {
	r, s := controlRig(t, "", nil)
	cs := r.session(t)
	s.SetAppState("immich", "STOPPING")
	s.SetAppState("plex", "CRASHED")
	for _, c := range []struct {
		name string
		args map[string]any
		want string
		msg  string
	}{
		{"unknown", map[string]any{"name": "nextclou", "action": "stop"}, CodeUnknownApp, ""},
		{"empty name", map[string]any{"name": "", "action": "stop"}, CodeInvalidInput, ""},
		{"empty names", map[string]any{"names": []string{}, "action": "stop"}, CodeInvalidInput, ""},
		{"empty name in a list", map[string]any{"names": []string{""}, "action": "stop"}, CodeUnknownApp, ""},
		{"own app by image", map[string]any{"name": "mcp", "action": "stop", "confirm": true}, CodeOwnApp, ""},
		{"bad action", map[string]any{"name": "jellyfin", "action": "delete", "confirm": true}, CodeInvalidAction, ""},
		{"start a running app", map[string]any{"name": "jellyfin", "action": "start"}, CodeWrongState, "RUNNING"},
		{"stop a stopped app", map[string]any{"name": "adguard", "action": "stop", "confirm": true}, CodeWrongState, "STOPPED"},
		{"redeploy while stopping", map[string]any{"name": "immich", "action": "redeploy", "confirm": true}, CodeWrongState, "STOPPING"},
		{"stop while stopping", map[string]any{"name": "immich", "action": "stop"}, CodeWrongState, "STOPPING"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := call(t, cs, "control_app", c.args)
			if got := itemErr(t, res); got != c.want || !strings.Contains(text(res), c.msg) {
				t.Fatalf("code %s: %s", got, text(res))
			}
		})
	}
	if len(s.Writes()) != 0 {
		t.Fatalf("writes for refused requests: %v", s.Writes())
	}
	// Own app by SELF_APP name, even stopped (no container to show the image).
	r2, s2 := controlRig(t, "adguard", nil)
	if c := itemErr(t, call(t, r2.session(t), "control_app", map[string]any{"name": "adguard", "action": "start", "confirm": true})); c != CodeOwnApp {
		t.Fatalf("SELF_APP: %s", c)
	}
	if len(s2.Writes()) != 0 {
		t.Fatal("own app written")
	}
}

// The state rules of design §5, every action against every state.
func TestControlAppStateRules(t *testing.T) {
	want := map[string]map[string]bool{
		"start":    {"STOPPED": true, "CRASHED": true},
		"stop":     {"RUNNING": true, "DEPLOYING": true, "CRASHED": true},
		"redeploy": {"RUNNING": true, "DEPLOYING": true, "CRASHED": true, "STOPPED": true},
	}
	for action, ok := range want {
		for _, st := range []string{"RUNNING", "DEPLOYING", "CRASHED", "STOPPED", "STOPPING"} {
			if stateOK(action, st) != ok[st] {
				t.Errorf("stateOK(%s, %s) = %v", action, st, !ok[st])
			}
		}
	}
}

func TestControlAppPreviewThenConfirm(t *testing.T) {
	r, s := controlRig(t, "", nil)
	cs := r.session(t)
	for _, a := range []map[string]any{{"name": "jellyfin", "action": "stop"}, {"name": "jellyfin", "action": "stop", "confirm": false}} {
		top := structured(t, call(t, cs, "control_app", a))
		m, _ := top["results"].([]any)[0].(map[string]any)
		if top["confirmed"] != false || m["from_state"] != "RUNNING" || m["state"] != nil || m["action"] != "stop" {
			t.Fatalf("preview: %v", m)
		}
	}
	golden(t, "control_app_preview", structured(t, call(t, cs, "control_app", map[string]any{"name": "jellyfin", "action": "stop"})))
	if len(s.Writes()) != 0 {
		t.Fatalf("preview wrote: %v", s.Writes())
	}
	// stop, start, redeploy: each runs its job with the app name only and moves the app.
	steps := []struct{ name, action, method, to string }{
		{"jellyfin", "stop", "app.stop", "STOPPED"},
		{"jellyfin", "start", "app.start", "RUNNING"},
		{"nextcloud", "redeploy", "app.redeploy", "RUNNING"},
		{"adguard", "redeploy", "app.redeploy", "RUNNING"},
	}
	for i, st := range steps {
		m := firstOf(t, call(t, cs, "control_app", map[string]any{"name": st.name, "action": st.action, "confirm": true}))
		if i == 0 {
			golden(t, "control_app", m)
		}
		if m["state"] != StateSuccess || m["action"] != st.action {
			t.Fatalf("%s: %v", st.action, m)
		}
		w := s.Writes()
		if len(w) != i+1 || w[i].Method != st.method || len(w[i].Params) != 1 || string(w[i].Params[0]) != `"`+st.name+`"` {
			t.Fatalf("writes: %+v", w)
		}
		pv := firstOf(t, call(t, cs, "control_app", map[string]any{"name": st.name, "action": "redeploy"}))
		if pv["from_state"] != st.to {
			t.Fatalf("%s now %v, want %s", st.name, pv["from_state"], st.to)
		}
	}
	// A stopped app can now be refused as wrong_state for stop.
	if c := itemErr(t, call(t, cs, "control_app", map[string]any{"name": "mcp", "action": "start"})); c != CodeOwnApp {
		t.Fatalf("own app: %s", c)
	}
}

func TestControlAppJobFailedAndRefused(t *testing.T) {
	r, s := controlRig(t, "", nil)
	s.SetJobOutcome("FAILED", "[EFAULT] boom")
	m := firstOf(t, call(t, r.session(t), "control_app", map[string]any{"name": "jellyfin", "action": "stop", "confirm": true}))
	if m["state"] != StateFailed || m["error"] != "[EFAULT] boom" {
		t.Fatalf("failed: %v", m)
	}
	s.SetJobOutcome("SUCCESS", "")
	s.SetRoles(fake.RoleAlertListRead, fake.RoleAppsRead) // EACCES: no APPS_WRITE
	m = firstOf(t, call(t, r.session(t), "control_app", map[string]any{"name": "jellyfin", "action": "stop", "confirm": true}))
	if m["state"] != StateFailed || m["error"] != "TrueNAS refused to start the stop" {
		t.Fatalf("refused: %v", m)
	}
}

// Locks are per app and shared by both tools: a busy app is refused alone,
// and other apps carry on.
func TestControlAppSharesLockWithUpdate(t *testing.T) {
	r, s := controlRig(t, "", func(o *Options) {
		o.UpdateTimeout, o.ControlTimeout = 400*time.Millisecond, 400*time.Millisecond
		o.ResponseWait, o.UpdateWait = 50*time.Millisecond, 50*time.Millisecond
	})
	s.SetJobOutcome("RUNNING", "")
	cs := r.session(t)
	if m := firstOf(t, call(t, cs, "control_app", map[string]any{"name": "jellyfin", "action": "stop", "confirm": true})); m["state"] != StateRunning {
		t.Fatalf("first: %v", m)
	}
	// The same app is busy for both tools; a batch of two refuses only that one.
	if c := itemErr(t, call(t, cs, "control_app", map[string]any{"name": "jellyfin", "action": "redeploy", "confirm": true})); c != CodeBusy {
		t.Fatalf("control during control: %s", c)
	}
	mixed := structured(t, call(t, cs, "control_app", map[string]any{"names": []string{"jellyfin", "nextcloud"}, "action": "redeploy", "confirm": true}))
	rs := mixed["results"].([]any)
	if rs[0].(map[string]any)["error"] != CodeBusy || rs[1].(map[string]any)["state"] != StateRunning {
		t.Fatalf("mixed: %v", mixed)
	}
	firstOf(t, call(t, cs, "control_app", map[string]any{"name": "jellyfin", "action": "redeploy"})) // a preview still works
	time.Sleep(600 * time.Millisecond)
	// Now an update holds its app against a control, and other apps are free.
	if m := firstOf(t, call(t, cs, "update_app", map[string]any{"name": "immich", "confirm": true})); m["state"] != StateRunning {
		t.Fatalf("update: %v", m)
	}
	if c := itemErr(t, call(t, cs, "control_app", map[string]any{"name": "immich", "action": "redeploy", "confirm": true})); c != CodeBusy {
		t.Fatalf("control during update: %s", c)
	}
	if m := firstOf(t, call(t, cs, "update_app", map[string]any{"names": []string{"nextcloud"}, "confirm": true})); m["error"] != nil {
		t.Fatalf("other app refused: %v", m)
	}
	time.Sleep(600 * time.Millisecond)
	s.SetJobOutcome("SUCCESS", "")
	if m := firstOf(t, call(t, cs, "control_app", map[string]any{"name": "immich", "action": "redeploy", "confirm": true})); m["state"] != StateSuccess {
		t.Fatalf("after: %v", m)
	}
}

// A lost reply to the start: the job is found by method and app.
func TestControlAppLostStartReply(t *testing.T) {
	r, s := controlRig(t, "", func(o *Options) { o.ResponseWait = 300 * time.Millisecond })
	s.SetDropWriteReply(true)
	cs := r.session(t)
	if m := firstOf(t, call(t, cs, "control_app", map[string]any{"name": "jellyfin", "action": "stop", "confirm": true})); m["state"] != StateRunning {
		t.Fatalf("first: %v", m)
	}
	s.SetDropWriteReply(false)
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		res := call(t, cs, "control_app", map[string]any{"name": "jellyfin", "action": "start", "confirm": true})
		if m := firstOf(t, res); m["error"] != CodeBusy {
			if m["state"] != StateSuccess {
				t.Fatalf("after: %v", m)
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("lock never released after the lost reply")
}
