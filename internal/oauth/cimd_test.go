package oauth

import (
	"context"
	"crypto/x509"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestIsPublicIP(t *testing.T) {
	for ip, want := range map[string]bool{
		"8.8.8.8": true, "160.79.104.1": true, "2606:4700::1111": true,
		"127.0.0.1": false, "10." + "1.2.3": false, "172." + "16.0.1": false, "192." + "168.1.1": false,
		"169.254.169.254": false, "100.64.0.1": false, "0.0.0.0": false, "::1": false,
		"fe80::1": false, "fd00::1": false, "::ffff:10." + "0.0.1": false, "::ffff:127.0.0.1": false,
		"224.0.0.1": false, "198.51.100.7": false, "64:ff9b::a00:1": false, "::127.0.0.1": false, "64:ff9b:1::1": false, "2001::1": false, "192.88.99.1": false,
	} {
		if got := isPublicIP(netip.MustParseAddr(ip)); got != want {
			t.Errorf("isPublicIP(%s)=%v want %v", ip, got, want)
		}
	}
}

func TestCIMDSSRFGuards(t *testing.T) {
	e := newEnv(t, NewMemStore())
	ctx := context.Background()
	pool := x509.NewCertPool()
	pool.AddCert(e.cimd.Certificate())
	private := "10.255." + "255.1"

	// Production guard with a trusting TLS config, so only the IP guard can
	// be what refuses the loopback server; it is never contacted.
	r := newCIMDResolver(CIMDConfig{RootCAs: pool, Timeout: time.Second, Clients: []AllowedClient{
		{ID: e.clientID}, {ID: "https://" + private + "/client.json"}, {ID: "https://localhost/client.json"}}})
	before := e.cimdHits.Load()
	for _, id := range []string{e.clientID, "https://" + private + "/client.json", "https://localhost/client.json"} {
		if _, err := r.Resolve(ctx, id); !errors.Is(err, errIPBlocked) {
			t.Fatalf("%s: want errIPBlocked, got %v", id, err)
		}
	}
	if e.cimdHits.Load() != before {
		t.Fatal("loopback server was contacted")
	}

	// Dial-time re-check: a name that resolves public passes the pre-check,
	// then the connect-time Control hook sees the real (private) address.
	calls := 0
	rb := newCIMDResolver(CIMDConfig{Timeout: time.Second,
		Clients: []AllowedClient{{ID: "https://rebind.test/client.json"}},
		LookupNetIP: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
		},
		IPAllowed: func(netip.Addr) bool { calls++; return calls == 1 }})
	if _, err := rb.Resolve(ctx, "https://rebind.test/client.json"); !errors.Is(err, errIPBlocked) || calls < 2 {
		t.Fatalf("rebinding: err=%v calls=%d", err, calls)
	}
	// A resolver answer containing any private address rejects the name.
	rm := newCIMDResolver(CIMDConfig{Timeout: time.Second, Clients: []AllowedClient{{ID: "https://mixed.test/client.json"}},
		LookupNetIP: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("127.0.0.1")}, nil
		}})
	if _, err := rm.Resolve(ctx, "https://mixed.test/client.json"); !errors.Is(err, errIPBlocked) {
		t.Fatalf("mixed answer: %v", err)
	}

	// Allowlist bypass attempts are refused before any network use.
	for _, id := range []string{
		"https://evil.example/client.json", e.cimd.URL + "/other.json", e.cimd.URL + "/client.json?x=1",
		e.cimd.URL + "/client.json#f", e.cimd.URL + "/%63lient.json", e.cimd.URL + "/./client.json",
		strings.ToUpper(e.cimd.URL) + "/client.json", "https://user@" + strings.TrimPrefix(e.cimd.URL, "https://") + "/client.json",
		e.cimd.URL + "./client.json", e.cimd.URL + "/client.json/", "http://" + strings.TrimPrefix(e.cimd.URL, "https://") + "/client.json",
		"https://claude.ai.evil.example/oauth/claude-code-client-metadata",
	} {
		if _, err := e.srv.cimd.Resolve(ctx, id); !errors.Is(err, errNotAllowed) {
			t.Errorf("%q: want errNotAllowed, got %v", id, err)
		}
	}

	// A redirect from the CIMD host is not followed.
	e.srv.cimd.cache = map[string]cimdEntry{}
	before = e.cimdHits.Load()
	if _, err := e.srv.cimd.Resolve(ctx, e.cimd.URL+"/redirect.json"); !errors.Is(err, errStatus) {
		t.Fatalf("redirect: want errStatus, got %v", err)
	}
	if e.cimdHits.Load() != before {
		t.Fatal("redirect target was fetched")
	}

	// A well-formed document over 64 KiB is refused for size, nothing else.
	if _, err := e.srv.cimd.Resolve(ctx, e.cimd.URL+"/valid-big.json"); !errors.Is(err, errTooLarge) {
		t.Fatalf("oversize: %v", err)
	}

	// Document client_id mismatch is its own error.
	e.cimdDoc = func(id string) map[string]any {
		return map[string]any{"client_id": id + "x", "client_name": "n", "redirect_uris": []string{testRedirect}}
	}
	e.srv.cimd.cache = map[string]cimdEntry{}
	if _, err := e.srv.cimd.Resolve(ctx, e.clientID); !errors.Is(err, errMismatch) {
		t.Fatalf("mismatch: %v", err)
	}
	e.cimdDoc = func(id string) map[string]any {
		return map[string]any{"client_id": id, "client_name": "n", "redirect_uris": []string{testRedirect}}
	}

	// Caching: a second resolve does not refetch; the cache expires.
	before = e.cimdHits.Load()
	for i := 0; i < 3; i++ {
		if _, err := e.srv.cimd.Resolve(ctx, e.clientID); err != nil {
			t.Fatal(err)
		}
	}
	if e.cimdHits.Load() != before+1 {
		t.Fatalf("expected 1 fetch, got %d", e.cimdHits.Load()-before)
	}
	e.advance(25 * time.Hour)
	e.srv.cimd.Resolve(ctx, e.clientID)
	if e.cimdHits.Load() != before+2 {
		t.Fatal("cache did not expire")
	}
}

func TestCacheTTLAndRedirectMatch(t *testing.T) {
	for cc, want := range map[string]time.Duration{
		"": time.Hour, "max-age=5": time.Minute, "max-age=600": 10 * time.Minute,
		"public, max-age=999999999": 24 * time.Hour, "no-store": 0, "max-age=abc": time.Hour,
	} {
		if got := cacheTTL(cc); got != want {
			t.Errorf("cacheTTL(%q)=%v want %v", cc, got, want)
		}
	}
	reg := []string{"https://claude.ai/api/mcp/auth_callback", "http://localhost/callback", "http://127.0.0.1/callback"}
	for got, want := range map[string]bool{
		"https://claude.ai/api/mcp/auth_callback":     true,
		"https://claude.ai:444/api/mcp/auth_callback": false,
		"http://localhost:8080/callback":              true,
		"http://127.0.0.1:1/callback":                 true,
		"http://localhost:8080/other":                 false,
		"http://[::1]:8080/callback":                  false,
		"http://localhost:8080/callback?x=1":          false,
	} {
		if redirectMatches(reg, got) != want {
			t.Errorf("redirectMatches(%q) want %v", got, want)
		}
	}
}

func TestClaudeHostedClientsPinnedCallback(t *testing.T) {
	r := newCIMDResolver(CIMDConfig{Clients: DefaultClients()})
	for _, id := range []string{
		"https://claude.ai/oauth/abc123", "https://claude.ai/a", "https://claude.ai/.well-known/x.json", "https://claude.ai/a/b/",
	} {
		u, ent, err := r.allowed(id)
		if err != nil || u.Host != "claude.ai" {
			t.Fatalf("%s refused: %v", id, err)
		}
		if len(ent.RedirectURIs) != 1 || ent.RedirectURIs[0] != ClaudeHostedCallback {
			t.Fatalf("%s: not pinned to the callback: %v", id, ent.RedirectURIs)
		}
		if !redirectMatches(ent.RedirectURIs, ClaudeHostedCallback) {
			t.Fatalf("%s: pinned callback not accepted", id)
		}
		for _, ru := range []string{
			"https://claude.ai/other", "https://evil.example/api/mcp/auth_callback", "http://claude.ai/api/mcp/auth_callback",
			ClaudeHostedCallback + "?x=1", ClaudeHostedCallback + "/", "http://localhost/callback", "https://claude.ai/api/mcp/auth_callback#f",
		} {
			if redirectMatches(ent.RedirectURIs, ru) {
				t.Fatalf("%s: accepted redirect %s", id, ru)
			}
		}
	}
	for _, id := range []string{
		"https://claude.ai.evil.com/oauth/x", "https://evil.com/claude.ai", "https://evil.com/https://claude.ai/x",
		"https://user@claude.ai/oauth/x", "https://claude.ai@evil.com/x", "https://claude.ai:443/oauth/x", "https://claude.ai:8443/x",
		"https://claude.ai/%2e%2e/x", "https://claude.ai/a/%2E%2E/x", "https://claude.ai/a/../x", "https://claude.ai/./x", "https://claude.ai//x",
		"https://Claude.AI/oauth/x", "https://CLAUDE.AI/oauth/x", "http://claude.ai/oauth/x", "https://claude.ai", "https://claude.ai/",
		"https://claude.ai/x?y=1", "https://claude.ai/x#f", "https://claude.ai/x\\y", "https://claude.ai/x y", "https://claude.ai/x\n",
	} {
		if _, _, err := r.allowed(id); !errors.Is(err, errNotAllowed) {
			t.Errorf("%q: want refused, got %v", id, err)
		}
	}
	// Claude Code's exact entry keeps its own loopback redirects.
	_, ent, err := r.allowed("https://claude.ai/oauth/claude-code-client-metadata")
	if err != nil || slices.Contains(ent.RedirectURIs, ClaudeHostedCallback) {
		t.Fatalf("claude code entry: %v %v", ent, err)
	}
}
