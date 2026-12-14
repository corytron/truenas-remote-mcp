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
