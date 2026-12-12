package oauth

import (
	"context"
	"net/netip"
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
		"224.0.0.1": false, "198.51.100.7": false, "64:ff9b::a00:1": false,
	} {
		if got := isPublicIP(netip.MustParseAddr(ip)); got != want {
			t.Errorf("isPublicIP(%s)=%v want %v", ip, got, want)
		}
	}
}

func TestCIMDSSRFGuards(t *testing.T) {
	e := newEnv(t, NewMemStore())
	ctx := context.Background()
	host := strings.TrimPrefix(e.cimd.URL, "https://")

	// Production guard: an allowlisted host that is loopback is refused, and
	// the server is never contacted.
	r := newCIMDResolver(CIMDConfig{AllowedHosts: []string{host, "10.255." + "255.1", "localhost"}, RootCAs: nil})
	before := e.cimdHits.Load()
	if _, err := r.Resolve(ctx, e.clientID); err == nil {
		t.Fatal("loopback CIMD host accepted")
	}
	if _, err := r.Resolve(ctx, "https://10.255."+"255.1/client.json"); err == nil {
		t.Fatal("10.x CIMD host accepted")
	}
	if _, err := r.Resolve(ctx, "https://localhost/client.json"); err == nil {
		t.Fatal("localhost CIMD host accepted")
	}
	if e.cimdHits.Load() != before {
		t.Fatal("loopback server was contacted")
	}

	// Allowlist is checked before any network use.
	if _, err := r.Resolve(ctx, "https://evil.example/client.json"); err == nil {
		t.Fatal("non-allowlisted host accepted")
	}

	// A redirect from the CIMD host is not followed.
	e.srv.cimd.cache = map[string]cimdEntry{}
	before = e.cimdHits.Load()
	if _, err := e.srv.cimd.Resolve(ctx, e.cimd.URL+"/redirect.json"); err == nil {
		t.Fatal("redirect followed or accepted")
	}
	if e.cimdHits.Load() != before {
		t.Fatal("redirect target was fetched")
	}

	// Oversize documents are refused.
	if _, err := e.srv.cimd.Resolve(ctx, e.cimd.URL+"/big.json"); err == nil {
		t.Fatal("oversize document accepted")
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
