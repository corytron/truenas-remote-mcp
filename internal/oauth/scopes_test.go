package oauth

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

// App updates scope (design §3.3, D27).
func TestAppUpdateScope(t *testing.T) {
	// Off: not advertised, and asking for it is refused.
	off := newEnv(t, NewMemStore())
	var md map[string]any
	jsonBody(t, off.get("/.well-known/oauth-authorization-server"), &md)
	if strings.Contains(strings.Join(anyStrings(md["scopes_supported"]), " "), ScopeAppsUpdate) {
		t.Fatalf("advertised while off: %v", md["scopes_supported"])
	}
	off.login()
	r := off.get("/authorize?" + off.authParams(map[string]string{"scope": ScopeRead + " " + ScopeAppsUpdate}).Encode())
	if loc := r.Header.Get("Location"); !strings.Contains(loc, "error=invalid_scope") {
		t.Fatalf("scope accepted while off: %d %s", r.StatusCode, loc)
	}

	// On: advertised, granted by default, shown on the consent page.
	e := newEnvScopes(t, NewMemStore(), AppUpdateScopes)
	var prm map[string]any
	jsonBody(t, e.get("/.well-known/oauth-protected-resource/mcp"), &prm)
	if !strings.Contains(strings.Join(anyStrings(prm["scopes_supported"]), " "), ScopeAppsUpdate) {
		t.Fatalf("not advertised: %v", prm["scopes_supported"])
	}
	e.login()
	f, page := e.consent(e.authParams(map[string]string{"scope": ""}))
	if !strings.Contains(page, `<input type="checkbox" name="allow_app_updates" value="1">`) ||
		strings.Contains(page, "checked") || !strings.Contains(page, "Update installed apps (this can restart apps)") {
		t.Fatalf("consent page lacks the unticked update checkbox: %s", page)
	}
	// Approve without ticking it: read only.
	code, tok := e.exchange(e.approve(f, "approve").Query().Get("code"), nil)
	if code != 200 || tok["scope"] != ScopeRead {
		t.Fatalf("unticked grant: %d %v", code, tok)
	}
	// Ticked: write is granted too.
	f, _ = e.consent(e.authParams(map[string]string{"scope": ""}))
	f.Set("allow_app_updates", "1")
	code, tok = e.exchange(e.approve(f, "approve").Query().Get("code"), nil)
	if code != 200 || tok["scope"] != ScopeRead+" "+ScopeAppsUpdate {
		t.Fatalf("ticked grant: %d %v", code, tok)
	}
	// Turning the feature off drops the scope from Verify, so the grant
	// carries no write while it is off.
	off2, err := New(Config{Issuer: e.srv.cfg.Issuer, Resource: e.srv.cfg.Resource, Store: e.store,
		Owner: e.srv.cfg.Owner, Sessions: e.srv.cfg.Sessions})
	if err != nil {
		t.Fatal(err)
	}
	ti, err := off2.Verify(tok["access_token"].(string))
	if err != nil || strings.Join(ti.Scopes, " ") != ScopeRead {
		t.Fatalf("verify while off: %v %v", ti.Scopes, err)
	}
	if ti, _ := e.srv.Verify(tok["access_token"].(string)); strings.Join(ti.Scopes, " ") != ScopeRead+" "+ScopeAppsUpdate {
		t.Fatalf("verify while on: %v", ti.Scopes)
	}

	// claude.ai asks only for the 401 challenge's scope (#65): the checkbox is
	// still offered, unticked, and ticking it grants the write scope.
	claude := map[string]string{"scope": ScopeRead + " " + ScopeOffline}
	f, page = e.consent(e.authParams(claude))
	if !strings.Contains(page, `<input type="checkbox" name="allow_app_updates" value="1">`) || strings.Contains(page, "checked") {
		t.Fatalf("read-only request lacks the unticked update checkbox: %s", page)
	}
	code, tok = e.exchange(e.approve(f, "approve").Query().Get("code"), nil)
	if code != 200 || strings.Contains(tok["scope"].(string), ScopeAppsUpdate) {
		t.Fatalf("unticked read-only grant: %d %v", code, tok)
	}
	f, _ = e.consent(e.authParams(claude))
	f.Set("allow_app_updates", "1")
	code, tok = e.exchange(e.approve(f, "approve").Query().Get("code"), nil)
	if code != 200 || !slices.Contains(strings.Fields(tok["scope"].(string)), ScopeAppsUpdate) ||
		!slices.Contains(strings.Fields(tok["scope"].(string)), ScopeRead) {
		t.Fatalf("ticked read-only grant: %d %v", code, tok)
	}
	// While off: no checkbox, and a forged tick grants nothing.
	f, page = off.consent(off.authParams(claude))
	if strings.Contains(page, "allow_app_updates") {
		t.Fatal("update checkbox shown while off")
	}
	f.Set("allow_app_updates", "1")
	if code, tok := off.exchange(off.approve(f, "approve").Query().Get("code"), nil); code != 200 ||
		strings.Contains(tok["scope"].(string), ScopeAppsUpdate) {
		t.Fatalf("forged tick while off: %d %v", code, tok)
	}

	// An older read-only grant cannot widen itself on refresh; an empty scope keeps it.
	_, tok = e.exchange(e.getCode(map[string]string{"scope": ScopeRead}), nil)
	rt := tok["refresh_token"].(string)
	if c, out := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {e.clientID},
		"scope": {ScopeAppsUpdate}}); c != 400 || out["error"] != "invalid_scope" {
		t.Fatalf("widening refresh: %d %v", c, out)
	}
	c, out := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {e.clientID}, "scope": {""}})
	if c != 200 || out["scope"] != ScopeRead {
		t.Fatalf("empty-scope refresh: %d %v", c, out)
	}
}

// App logs scope (design §3.3, D32) and the table of optional scopes: each
// is its own unticked checkbox, offered whenever its feature is on, granted
// only when ticked and on, ignored by Verify while off.
func TestAppLogsScope(t *testing.T) {
	const box = `<input type="checkbox" name="allow_app_logs" value="1">`
	const upd = `<input type="checkbox" name="allow_app_updates" value="1">`
	claude := map[string]string{"scope": ScopeRead + " " + ScopeOffline} // #65: only the challenge's scope

	// Off: not advertised, refused when asked for, no checkbox, a forged tick grants nothing.
	off := newEnv(t, NewMemStore())
	var md map[string]any
	jsonBody(t, off.get("/.well-known/oauth-authorization-server"), &md)
	if slices.Contains(anyStrings(md["scopes_supported"]), ScopeAppsLogs) {
		t.Fatalf("advertised while off: %v", md["scopes_supported"])
	}
	off.login()
	if r := off.get("/authorize?" + off.authParams(map[string]string{"scope": ScopeRead + " " + ScopeAppsLogs}).Encode()); !strings.Contains(r.Header.Get("Location"), "error=invalid_scope") {
		t.Fatalf("scope accepted while off: %d", r.StatusCode)
	}
	f, page := off.consent(off.authParams(claude))
	if strings.Contains(page, "allow_app_logs") {
		t.Fatal("logs checkbox shown while off")
	}
	f.Set("allow_app_logs", "1")
	if code, tok := off.exchange(off.approve(f, "approve").Query().Get("code"), nil); code != 200 || strings.Contains(tok["scope"].(string), ScopeAppsLogs) {
		t.Fatalf("forged tick while off: %d %v", code, tok)
	}

	// Logs on, updates off: advertised, own checkbox, no update checkbox.
	e := newEnvScopes(t, NewMemStore(), ScopesFor(false, true, false))
	var prm map[string]any
	jsonBody(t, e.get("/.well-known/oauth-protected-resource/mcp"), &prm)
	if !slices.Contains(anyStrings(prm["scopes_supported"]), ScopeAppsLogs) || slices.Contains(anyStrings(prm["scopes_supported"]), ScopeAppsUpdate) {
		t.Fatalf("scopes_supported: %v", prm["scopes_supported"])
	}
	e.login()
	f, page = e.consent(e.authParams(claude))
	if !strings.Contains(page, box) || strings.Contains(page, "checked") || strings.Contains(page, upd) ||
		!strings.Contains(page, "Read app logs (log text leaves the NAS)") {
		t.Fatalf("consent page: %s", page)
	}
	// Unticked: read only.
	if code, tok := e.exchange(e.approve(f, "approve").Query().Get("code"), nil); code != 200 || strings.Contains(tok["scope"].(string), ScopeAppsLogs) {
		t.Fatalf("unticked: %d %v", code, tok)
	}
	// Ticked: granted, and Verify drops it again while the feature is off.
	f, _ = e.consent(e.authParams(claude))
	f.Set("allow_app_logs", "1")
	code, tok := e.exchange(e.approve(f, "approve").Query().Get("code"), nil)
	if code != 200 || !slices.Contains(strings.Fields(tok["scope"].(string)), ScopeAppsLogs) {
		t.Fatalf("ticked: %d %v", code, tok)
	}
	if ti, err := e.srv.Verify(tok["access_token"].(string)); err != nil || !slices.Contains(ti.Scopes, ScopeAppsLogs) {
		t.Fatalf("verify on: %v %v", ti.Scopes, err)
	}
	offSrv, err := New(Config{Issuer: e.srv.cfg.Issuer, Resource: e.srv.cfg.Resource, Store: e.store,
		Owner: e.srv.cfg.Owner, Sessions: e.srv.cfg.Sessions})
	if err != nil {
		t.Fatal(err)
	}
	if ti, err := offSrv.Verify(tok["access_token"].(string)); err != nil || slices.Contains(ti.Scopes, ScopeAppsLogs) {
		t.Fatalf("verify while off: %v %v", ti.Scopes, err)
	}
	// A refresh cannot widen a read-only grant to logs.
	_, tok = e.exchange(e.getCode(map[string]string{"scope": ScopeRead}), nil)
	if c, out := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)},
		"client_id": {e.clientID}, "scope": {ScopeAppsLogs}}); c != 400 || out["error"] != "invalid_scope" {
		t.Fatalf("widening refresh: %d %v", c, out)
	}

	// Both on: two independent unticked boxes.
	both := newEnvScopes(t, NewMemStore(), ScopesFor(true, true, false))
	both.login()
	_, page = both.consent(both.authParams(claude))
	if !strings.Contains(page, box) || !strings.Contains(page, upd) || strings.Contains(page, "checked") {
		t.Fatalf("both page: %s", page)
	}
	grant := func(tick ...string) string {
		f, _ := both.consent(both.authParams(claude))
		for _, k := range tick {
			f.Set(k, "1")
		}
		code, tok := both.exchange(both.approve(f, "approve").Query().Get("code"), nil)
		if code != 200 {
			t.Fatalf("exchange: %d %v", code, tok)
		}
		return tok["scope"].(string)
	}
	has := func(scope string, want ...string) {
		t.Helper()
		got := strings.Fields(scope)
		if !slices.Contains(got, ScopeRead) || len(got) != len(want)+2 { // read, offline_access, the optional ones
			t.Fatalf("granted %q, want read plus %v", scope, want)
		}
		for _, w := range want {
			if !slices.Contains(got, w) {
				t.Fatalf("granted %q, want %s", scope, w)
			}
		}
	}
	has(grant())
	has(grant("allow_app_logs"), ScopeAppsLogs)
	has(grant("allow_app_updates"), ScopeAppsUpdate)
	has(grant("allow_app_logs", "allow_app_updates"), ScopeAppsLogs, ScopeAppsUpdate)
}

// App control scope (design §3.3, D32): same rules as the other optional scopes.
func TestAppControlScope(t *testing.T) {
	const box = `<input type="checkbox" name="allow_app_control" value="1">`
	claude := map[string]string{"scope": ScopeRead + " " + ScopeOffline}

	// Off: not advertised, refused when asked for, no checkbox, a forged tick grants nothing.
	off := newEnv(t, NewMemStore())
	var md map[string]any
	jsonBody(t, off.get("/.well-known/oauth-authorization-server"), &md)
	if slices.Contains(anyStrings(md["scopes_supported"]), ScopeAppsControl) {
		t.Fatalf("advertised while off: %v", md["scopes_supported"])
	}
	off.login()
	if r := off.get("/authorize?" + off.authParams(map[string]string{"scope": ScopeRead + " " + ScopeAppsControl}).Encode()); !strings.Contains(r.Header.Get("Location"), "error=invalid_scope") {
		t.Fatalf("scope accepted while off: %d", r.StatusCode)
	}
	f, page := off.consent(off.authParams(claude))
	if strings.Contains(page, "allow_app_control") {
		t.Fatal("control checkbox shown while off")
	}
	f.Set("allow_app_control", "1")
	if code, tok := off.exchange(off.approve(f, "approve").Query().Get("code"), nil); code != 200 || strings.Contains(tok["scope"].(string), ScopeAppsControl) {
		t.Fatalf("forged tick while off: %d %v", code, tok)
	}

	// On alone: advertised, own unticked checkbox with its text.
	e := newEnvScopes(t, NewMemStore(), ScopesFor(false, false, true))
	e.login()
	f, page = e.consent(e.authParams(claude))
	if !strings.Contains(page, box) || strings.Contains(page, "checked") || strings.Contains(page, "allow_app_updates") ||
		!strings.Contains(page, "Start, stop and redeploy apps") {
		t.Fatalf("consent page: %s", page)
	}
	if code, tok := e.exchange(e.approve(f, "approve").Query().Get("code"), nil); code != 200 || strings.Contains(tok["scope"].(string), ScopeAppsControl) {
		t.Fatalf("unticked: %d %v", code, tok)
	}
	f, _ = e.consent(e.authParams(claude))
	f.Set("allow_app_control", "1")
	code, tok := e.exchange(e.approve(f, "approve").Query().Get("code"), nil)
	if code != 200 || !slices.Contains(strings.Fields(tok["scope"].(string)), ScopeAppsControl) {
		t.Fatalf("ticked: %d %v", code, tok)
	}
	if ti, err := e.srv.Verify(tok["access_token"].(string)); err != nil || !slices.Contains(ti.Scopes, ScopeAppsControl) {
		t.Fatalf("verify on: %v %v", ti.Scopes, err)
	}
	offSrv, err := New(Config{Issuer: e.srv.cfg.Issuer, Resource: e.srv.cfg.Resource, Store: e.store,
		Owner: e.srv.cfg.Owner, Sessions: e.srv.cfg.Sessions})
	if err != nil {
		t.Fatal(err)
	}
	if ti, err := offSrv.Verify(tok["access_token"].(string)); err != nil || slices.Contains(ti.Scopes, ScopeAppsControl) {
		t.Fatalf("verify while off: %v %v", ti.Scopes, err)
	}
	// A refresh cannot widen a read-only grant to control.
	_, tok = e.exchange(e.getCode(map[string]string{"scope": ScopeRead}), nil)
	if c, out := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)},
		"client_id": {e.clientID}, "scope": {ScopeAppsControl}}); c != 400 || out["error"] != "invalid_scope" {
		t.Fatalf("widening refresh: %d %v", c, out)
	}

	// All three on: three independent unticked boxes.
	all := newEnvScopes(t, NewMemStore(), ScopesFor(true, true, true))
	all.login()
	_, page = all.consent(all.authParams(claude))
	for _, k := range []string{"allow_app_updates", "allow_app_logs", "allow_app_control"} {
		if !strings.Contains(page, `name="`+k+`"`) {
			t.Fatalf("missing %s: %s", k, page)
		}
	}
	if strings.Contains(page, "checked") {
		t.Fatalf("a box is pre-ticked: %s", page)
	}
	grant := func(tick ...string) []string {
		f, _ := all.consent(all.authParams(claude))
		for _, k := range tick {
			f.Set(k, "1")
		}
		code, tok := all.exchange(all.approve(f, "approve").Query().Get("code"), nil)
		if code != 200 {
			t.Fatalf("exchange: %d %v", code, tok)
		}
		return strings.Fields(tok["scope"].(string))
	}
	if got := grant(); len(got) != 2 {
		t.Fatalf("none ticked: %v", got)
	}
	if got := grant("allow_app_control"); len(got) != 3 || !slices.Contains(got, ScopeAppsControl) {
		t.Fatalf("control only: %v", got)
	}
	if got := grant("allow_app_logs", "allow_app_updates"); len(got) != 4 || slices.Contains(got, ScopeAppsControl) {
		t.Fatalf("logs+updates: %v", got)
	}
	if got := grant("allow_app_logs", "allow_app_updates", "allow_app_control"); len(got) != 5 {
		t.Fatalf("all: %v", got)
	}
}

// System logs scope (design §3.3, D36): same rules as the other optional scopes.
func TestSystemLogsScope(t *testing.T) {
	const box = `<input type="checkbox" name="allow_system_logs" value="1">`
	claude := map[string]string{"scope": ScopeRead + " " + ScopeOffline}
	off := newEnv(t, NewMemStore())
	off.login()
	if r := off.get("/authorize?" + off.authParams(map[string]string{"scope": ScopeRead + " " + ScopeSystemLogs}).Encode()); !strings.Contains(r.Header.Get("Location"), "error=invalid_scope") {
		t.Fatalf("scope accepted while off: %d", r.StatusCode)
	}
	if _, page := off.consent(off.authParams(claude)); strings.Contains(page, "allow_system_logs") {
		t.Fatal("checkbox shown while off")
	}
	e := newEnvScopes(t, NewMemStore(), ScopesFor(false, false, false, ScopeSystemLogs))
	e.login()
	f, page := e.consent(e.authParams(claude))
	if !strings.Contains(page, box) || strings.Contains(page, "checked") || !strings.Contains(page, "Read system and VM logs (log text leaves the NAS)") {
		t.Fatalf("consent page: %s", page)
	}
	if code, tok := e.exchange(e.approve(f, "approve").Query().Get("code"), nil); code != 200 || strings.Contains(tok["scope"].(string), ScopeSystemLogs) {
		t.Fatalf("unticked: %d %v", code, tok)
	}
	f, _ = e.consent(e.authParams(claude))
	f.Set("allow_system_logs", "1")
	code, tok := e.exchange(e.approve(f, "approve").Query().Get("code"), nil)
	if code != 200 || !slices.Contains(strings.Fields(tok["scope"].(string)), ScopeSystemLogs) {
		t.Fatalf("ticked: %d %v", code, tok)
	}
}

// VM scopes (design §3.3, D37): two more optional checkboxes; manage does not imply control.
func TestVMScopes(t *testing.T) {
	claude := map[string]string{"scope": ScopeRead + " " + ScopeOffline}
	for _, c := range []struct{ scope, field, text string }{
		{ScopeVMsControl, "allow_vm_control", "Start, stop and restart virtual machines"},
		{ScopeVMsManage, "allow_vm_manage", "Create, change and delete virtual machines and their disks"},
	} {
		off := newEnv(t, NewMemStore())
		off.login()
		if r := off.get("/authorize?" + off.authParams(map[string]string{"scope": ScopeRead + " " + c.scope}).Encode()); !strings.Contains(r.Header.Get("Location"), "error=invalid_scope") {
			t.Fatalf("%s accepted while off", c.scope)
		}
		e := newEnvScopes(t, NewMemStore(), ScopesFor(false, false, false, c.scope))
		e.login()
		f, page := e.consent(e.authParams(claude))
		if !strings.Contains(page, `name="`+c.field+`"`) || !strings.Contains(page, c.text) || strings.Contains(page, "checked") {
			t.Fatalf("%s consent page: %s", c.scope, page)
		}
		f.Set(c.field, "1")
		code, tok := e.exchange(e.approve(f, "approve").Query().Get("code"), nil)
		if code != 200 || !slices.Contains(strings.Fields(tok["scope"].(string)), c.scope) {
			t.Fatalf("ticked: %d %v", code, tok)
		}
		other := ScopeVMsManage
		if c.scope == ScopeVMsManage {
			other = ScopeVMsControl
		}
		if slices.Contains(strings.Fields(tok["scope"].(string)), other) {
			t.Fatalf("%s implied %s", c.scope, other)
		}
	}
}
