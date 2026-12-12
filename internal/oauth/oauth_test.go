package oauth

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func TestEndToEnd(t *testing.T) {
	for name, mk := range stores(t) {
		t.Run(name, func(t *testing.T) { endToEnd(t, mk()) })
	}
}

func endToEnd(t *testing.T, st Store) {
	e := newEnv(t, st)

	// Discovery.
	for _, p := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"} {
		var m map[string]any
		jsonBody(t, e.get(p), &m)
		if m["resource"] != e.as.URL+"/mcp" || m["authorization_servers"].([]any)[0] != e.as.URL {
			t.Fatalf("PRM %s: %v", p, m)
		}
	}
	var md map[string]any
	jsonBody(t, e.get("/.well-known/oauth-authorization-server"), &md)
	if md["client_id_metadata_document_supported"] != true ||
		md["token_endpoint_auth_methods_supported"].([]any)[0] != "none" ||
		md["code_challenge_methods_supported"].([]any)[0] != "S256" ||
		md["authorization_endpoint"] != e.as.URL+"/authorize" || md["registration_endpoint"] != nil ||
		!strings.Contains(strings.Join(anyStrings(md["scopes_supported"]), " "), "offline_access") {
		t.Fatalf("metadata: %v", md)
	}

	// Not signed in: owner seam begins login, preserving the request.
	r := e.get("/authorize?" + e.authParams(nil).Encode())
	if b := body(r); r.StatusCode != 401 || !strings.Contains(b, "login required:/authorize?") {
		t.Fatalf("expected login, got %d %s", r.StatusCode, b)
	}

	// Consent shows the origin host, and a bad CSRF token is refused.
	e.login()
	f, page := e.consent(e.authParams(nil))
	if !strings.Contains(page, strings.TrimPrefix(e.cimd.URL, "https://")) || strings.Contains(page, "Test Client") {
		t.Fatalf("consent page should show origin host, not client_name: %s", page)
	}
	bad := cloneValues(f)
	bad.Set("csrf", "nope")
	bad.Set("decision", "approve")
	if r, _ := e.cl.PostForm(e.as.URL+"/consent", bad); r.StatusCode != 403 {
		t.Fatalf("bad csrf: %d", r.StatusCode)
	}
	// Deny.
	if u := e.approve(f, "deny"); u.Query().Get("error") != "access_denied" || u.Query().Get("state") != "st4te" {
		t.Fatalf("deny: %s", u)
	}

	// Approve -> code -> token.
	u := e.approve(f, "approve")
	if u.Query().Get("state") != "st4te" || u.Query().Get("iss") != e.as.URL || !strings.HasPrefix(u.String(), testRedirect) {
		t.Fatalf("redirect: %s", u)
	}
	status, tok := e.exchange(u.Query().Get("code"), nil)
	if status != 200 || tok["token_type"] != "Bearer" || tok["expires_in"] != float64(900) {
		t.Fatalf("token: %d %v", status, tok)
	}
	at, rt := str(tok, "access_token"), str(tok, "refresh_token")
	info, err := e.srv.Verify(at)
	if err != nil || info.Audience != e.as.URL+"/mcp" || info.UserID != "owner" ||
		info.Expiration.Sub(e.now()) > 15*time.Minute || len(info.Scopes) != 2 {
		t.Fatalf("verify: %v %+v", err, info)
	}
	if _, err := e.srv.Verify("garbage"); err == nil {
		t.Fatal("garbage token verified")
	}

	// Only hashes are stored.
	if _, ok, _ := e.store.GetAccess(at); ok {
		t.Fatal("plaintext access token stored")
	}
	if _, ok, _ := e.store.GetRefresh(rt); ok {
		t.Fatal("plaintext refresh token stored")
	}

	// Sessions API.
	ss, _ := e.srv.ListSessions(context.Background())
	if len(ss) != 1 || ss[0].ClientOrigin != strings.TrimPrefix(e.cimd.URL, "https://") || ss[0].LastIP == "" {
		t.Fatalf("sessions: %+v", ss)
	}

	// Refresh rotation.
	e.advance(time.Minute)
	status, tok2 := e.refresh(rt)
	if status != 200 || str(tok2, "refresh_token") == rt || str(tok2, "access_token") == at {
		t.Fatalf("refresh: %d %v", status, tok2)
	}
	rt2 := str(tok2, "refresh_token")
	ss, _ = e.srv.ListSessions(context.Background())
	if !ss[0].LastUsed.After(ss[0].Created) {
		t.Fatalf("last used not updated: %+v", ss[0])
	}

	// Reuse of the rotated-out token revokes the family, including the newest tokens.
	if status, out := e.refresh(rt); status != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("reuse: %d %v", status, out)
	}
	if status, out := e.refresh(rt2); status != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("family should be dead: %d %v", status, out)
	}
	if _, err := e.srv.Verify(str(tok2, "access_token")); err == nil {
		t.Fatal("access token survived family revocation")
	}

	// Fresh grant: revoke via RFC 7009 using the refresh token.
	status, tok3 := e.exchange(e.getCode(nil), nil)
	if status != 200 {
		t.Fatal(tok3)
	}
	rr, _ := e.cl.PostForm(e.as.URL+"/revoke", url.Values{"token": {str(tok3, "refresh_token")}})
	if rr.StatusCode != 200 {
		t.Fatalf("revoke: %d", rr.StatusCode)
	}
	if _, err := e.srv.Verify(str(tok3, "access_token")); err == nil {
		t.Fatal("access token survived /revoke")
	}
	if rr, _ := e.cl.PostForm(e.as.URL+"/revoke", url.Values{"token": {"unknown"}}); rr.StatusCode != 200 {
		t.Fatal("unknown token must still be 200")
	}

	// Sessions API: revoke one, revoke all.
	for i := 0; i < 2; i++ {
		if s, tk := e.exchange(e.getCode(nil), nil); s != 200 {
			t.Fatal(tk)
		}
	}
	ss, _ = e.srv.ListSessions(context.Background())
	if len(ss) != 2 {
		t.Fatalf("want 2 sessions, got %d", len(ss))
	}
	if err := e.srv.RevokeSession(context.Background(), ss[0].ID); err != nil {
		t.Fatal(err)
	}
	if n, err := e.srv.RevokeAll(context.Background()); err != nil || n != 1 {
		t.Fatalf("revoke all: %d %v", n, err)
	}

	// Access token expiry.
	_, tk := e.exchange(e.getCode(nil), nil)
	e.advance(16 * time.Minute)
	if _, err := e.srv.Verify(str(tk, "access_token")); err == nil {
		t.Fatal("expired access token verified")
	}
}

func TestAuthorizeNegatives(t *testing.T) {
	e := newEnv(t, NewMemStore())
	cases := []struct {
		name  string
		mods  map[string]string
		fatal bool   // shown, not redirected
		errc  string // redirect error code
	}{
		{"wrong redirect", map[string]string{"redirect_uri": "https://evil.example/cb"}, true, ""},
		{"redirect prefix trick", map[string]string{"redirect_uri": testRedirect + "/x"}, true, ""},
		{"http non-loopback redirect", map[string]string{"redirect_uri": "http://claude.ai/api/mcp/auth_callback"}, true, ""},
		{"loopback any port", map[string]string{"redirect_uri": "http://localhost:51234/callback"}, false, ""},
		{"missing PKCE", map[string]string{"code_challenge": "", "code_challenge_method": ""}, false, "invalid_request"},
		{"plain PKCE", map[string]string{"code_challenge_method": "plain"}, false, "invalid_request"},
		{"S256 method missing", map[string]string{"code_challenge_method": ""}, false, "invalid_request"},
		{"short challenge", map[string]string{"code_challenge": "abc"}, false, "invalid_request"},
		{"wrong resource", map[string]string{"resource": "https://other.example/mcp"}, false, "invalid_target"},
		{"unknown scope", map[string]string{"scope": "admin"}, false, "invalid_scope"},
		{"bad response_type", map[string]string{"response_type": "token"}, false, "unsupported_response_type"},
		{"client not allowlisted", map[string]string{"client_id": "https://evil.example/client.json"}, true, ""},
		{"client http", map[string]string{"client_id": "http://claude.ai/client.json"}, true, ""},
		{"client not a URL", map[string]string{"client_id": "abc"}, true, ""},
		{"no resource defaults", map[string]string{"resource": ""}, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := e.get("/authorize?" + e.authParams(c.mods).Encode())
			loc := r.Header.Get("Location")
			b := body(r)
			switch {
			case c.fatal:
				if r.StatusCode != 400 || loc != "" {
					t.Fatalf("want fatal 400, got %d loc=%q", r.StatusCode, loc)
				}
			case c.errc != "":
				u, _ := url.Parse(loc)
				if r.StatusCode != 302 || u == nil || u.Query().Get("error") != c.errc || u.Query().Get("state") != "st4te" {
					t.Fatalf("want redirect error %s, got %d %q", c.errc, r.StatusCode, loc)
				}
			default:
				if r.StatusCode != 401 { // valid, goes on to owner login
					t.Fatalf("want login (401), got %d %s", r.StatusCode, b)
				}
			}
		})
	}
	// Duplicate parameters are refused.
	if r := e.get("/authorize?" + e.authParams(nil).Encode() + "&state=again"); r.StatusCode != 400 {
		t.Fatalf("dup param: %d", r.StatusCode)
	}
}

func TestCIMDDocumentMismatch(t *testing.T) {
	e := newEnv(t, NewMemStore())
	for name, doc := range map[string]func(string) map[string]any{
		"client_id differs": func(id string) map[string]any {
			return map[string]any{"client_id": id + "x", "client_name": "n", "redirect_uris": []string{testRedirect}}
		},
		"secret method": func(id string) map[string]any {
			return map[string]any{"client_id": id, "client_name": "n", "redirect_uris": []string{testRedirect}, "token_endpoint_auth_method": "client_secret_post"}
		},
		"no redirects": func(id string) map[string]any { return map[string]any{"client_id": id, "client_name": "n"} },
	} {
		t.Run(name, func(t *testing.T) {
			e.cimdDoc = doc
			e.srv.cimd.cache = map[string]cimdEntry{}
			if r := e.get("/authorize?" + e.authParams(nil).Encode()); r.StatusCode != 400 {
				t.Fatalf("want 400, got %d", r.StatusCode)
			}
		})
	}
}

func TestTokenNegatives(t *testing.T) {
	e := newEnv(t, NewMemStore())
	grant := func(name string, mods map[string]string) {
		t.Helper()
		if s, out := e.exchange(e.getCode(nil), mods); s != 400 {
			t.Fatalf("%s: want 400, got %d %v", name, s, out)
		} else if out["error"] == "" {
			t.Fatalf("%s: no error code", name)
		}
	}
	grant("wrong verifier", map[string]string{"code_verifier": strings.Repeat("w", 43)})
	grant("short verifier", map[string]string{"code_verifier": "x"})
	grant("wrong redirect", map[string]string{"redirect_uri": "http://localhost/callback"})
	grant("wrong client", map[string]string{"client_id": "https://evil.example/c.json"})
	if s, out := e.exchange(e.getCode(nil), map[string]string{"resource": "https://other.example/mcp"}); s != 400 || out["error"] != "invalid_target" {
		t.Fatalf("wrong resource: %d %v", s, out)
	}

	// Reused code: second use fails and kills the tokens from the first.
	code := e.getCode(nil)
	s1, tok := e.exchange(code, nil)
	if s1 != 200 {
		t.Fatal(tok)
	}
	if s2, out := e.exchange(code, nil); s2 != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("code reuse: %d %v", s2, out)
	}
	if _, err := e.srv.Verify(str(tok, "access_token")); err == nil {
		t.Fatal("tokens survived code replay")
	}

	// Expired code.
	code = e.getCode(nil)
	e.advance(61 * time.Second)
	if s, out := e.exchange(code, nil); s != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("expired code: %d %v", s, out)
	}

	// Form-only, grant types, wrong client on refresh.
	r, _ := e.cl.Post(e.as.URL+"/token", "application/json", strings.NewReader(`{"grant_type":"refresh_token"}`))
	if r.StatusCode != 400 {
		t.Fatalf("json token request: %d", r.StatusCode)
	}
	if s, out := e.token(url.Values{"grant_type": {"password"}}); s != 400 || out["error"] != "unsupported_grant_type" {
		t.Fatalf("grant type: %d %v", s, out)
	}
	_, tok = e.exchange(e.getCode(nil), nil)
	if s, out := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {str(tok, "refresh_token")}, "client_id": {"https://evil.example/c.json"}}); s != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("refresh wrong client: %d %v", s, out)
	}
	if s, out := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {str(tok, "refresh_token")}, "client_id": {e.clientID}, "scope": {"truenas:read admin"}}); s != 400 {
		t.Fatalf("scope escalation: %d %v", s, out)
	}
}

func TestVerifyWrongAudience(t *testing.T) {
	st := NewMemStore()
	e := newEnv(t, st)
	st.PutGrant(Family{ID: "f"}, RefreshRecord{Hash: "r", FamilyID: "f"},
		AccessRecord{Hash: hashToken("tok"), FamilyID: "f", Audience: "https://other.example/mcp", Expires: e.now().Add(time.Hour)})
	if _, err := e.srv.Verify("tok"); err == nil {
		t.Fatal("token for another audience verified")
	}
}

func TestOwnerPathRateLimit(t *testing.T) {
	e := newEnv(t, NewMemStore())
	l := NewRateLimiter(1, 3, "")
	n := 0
	for i := 0; i < 10; i++ {
		if l.Allow("1.2.3.4") {
			n++
		}
	}
	if n != 3 || !l.Allow("5.6.7.8") {
		t.Fatalf("burst %d", n)
	}
	h := e.srv.RateLimiter()
	_ = h
	req, _ := http.NewRequest("GET", "/", nil)
	req.RemoteAddr = "9.9.9.9:1"
	req.Header.Set("X-Real-Ip", "1.1.1.1")
	if clientIP(req, "") != "9.9.9.9" || clientIP(req, "X-Real-Ip") != "1.1.1.1" {
		t.Fatal("trusted header handling")
	}
}

func FuzzParseAuthorize(f *testing.F) {
	s, _ := New(Config{Issuer: "https://mcp.example.net", Resource: "https://mcp.example.net/mcp",
		Store: NewMemStore(), Owner: fakeOwner{}, Sessions: mustMgr()})
	f.Add("response_type=code&client_id=https://claude.ai/c.json&redirect_uri=https://claude.ai/cb&code_challenge=" + strings.Repeat("a", 43) + "&code_challenge_method=S256&scope=offline_access")
	f.Add("client_id=%00&client_id=x&state=\x7f")
	f.Fuzz(func(t *testing.T, q string) {
		v, err := url.ParseQuery(q)
		if err != nil {
			return
		}
		req, perr := s.parseAuthorize(v)
		if perr != nil {
			return
		}
		if !challengeRE.MatchString(req.Challenge) || req.Resource != s.cfg.Resource || len(req.Scopes) == 0 || len(req.State) > 512 {
			t.Fatalf("accepted invalid request: %+v", req)
		}
		if _, err := parseRedirectURI(req.RedirectURI); err != nil {
			t.Fatalf("accepted bad redirect: %q", req.RedirectURI)
		}
	})
}

func FuzzParseTokenForm(f *testing.F) {
	f.Add("grant_type=authorization_code&code=a&code_verifier=" + strings.Repeat("a", 43))
	f.Add("a=1&a=2")
	f.Add("%zz=%")
	f.Fuzz(func(t *testing.T, b string) {
		p, e := parseTokenForm(b)
		if e != nil {
			return
		}
		v, _ := url.ParseQuery(b)
		for k, val := range p {
			if len(v[k]) != 1 || v[k][0] != val {
				t.Fatalf("param mismatch for %q", k)
			}
		}
	})
}
