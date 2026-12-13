package oauth

import (
	"net/url"
	"strings"
	"testing"
)

// The owner pages' CSP (design §3.4): as before, plus only style-src and
// img-src 'self' for the shared layout's stylesheet, logo and favicon.
func TestPagesCSP(t *testing.T) {
	e := newEnv(t, NewMemStore())
	e.login()
	consent := e.get("/authorize?" + e.authParams(nil).Encode())
	errp := e.get("/authorize?" + url.Values{"client_id": {"nope"}}.Encode())
	sessions := e.get("/sessions")
	for name, c := range map[string]struct {
		got, want string
	}{
		"consent":  {consent.Header.Get("Content-Security-Policy"), "default-src 'none'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'"},
		"error":    {errp.Header.Get("Content-Security-Policy"), "default-src 'none'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'"},
		"sessions": {sessions.Header.Get("Content-Security-Policy"), "default-src 'none'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"},
	} {
		if c.got != c.want {
			t.Errorf("%s CSP %q, want %q", name, c.got, c.want)
		}
	}
	if errp.StatusCode != 400 || !strings.Contains(body(errp), "Authorization error") {
		t.Fatalf("error page: %d", errp.StatusCode)
	}
	for _, p := range []string{body(consent), body(sessions)} {
		if strings.Contains(p, "<script") || strings.Contains(p, " style=") || strings.Contains(p, "<style") {
			t.Fatal("script or inline style on a page without script-src")
		}
	}
}
