package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/config"
	"github.com/corytron/truenas-remote-mcp/test/fake"
)

func testConfig(t *testing.T, s *fake.Server) config.Config {
	return config.Config{
		Listen: "127.0.0.1:0", PublicURL: "https://mcp.example.net", NASURL: s.URL(), NASUser: s.Username(), NASAPIKey: s.APIKey(),
		NASFingerprint: s.Fingerprint(), DataDir: t.TempDir(), CursorKey: []byte(strings.Repeat("c", 16)),
		SessionKey: []byte(strings.Repeat("s", 32)), PollInterval: time.Second, LogLevel: "info",
	}
}

func TestRefusesWithoutOwnerAuthenticator(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	err := run(context.Background(), testConfig(t, s), slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err == nil || !strings.Contains(err.Error(), "refusing to start") {
		t.Fatalf("err = %v", err)
	}
}

func TestServeAndShutdown(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	cfg := testConfig(t, s)
	cfg.DevInsecureOwner = true
	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan string, 1), make(chan error, 1)
	go func() { done <- run(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), ready) }()
	base := "http://" + <-ready

	resp, err := http.Get(base + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	var hz map[string]any
	json.NewDecoder(resp.Body).Decode(&hz)
	resp.Body.Close()
	if resp.StatusCode != 200 || hz["status"] != "ok" || len(hz) != 1 {
		t.Fatalf("healthz: %d %v", resp.StatusCode, hz)
	}
	if healthcheck(strings.TrimPrefix(base, "http://")) != 0 {
		t.Error("healthcheck subcommand failed")
	}

	resp, err = http.Post(base+"/mcp", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if want := `Bearer resource_metadata="https://mcp.example.net/.well-known/oauth-protected-resource/mcp", scope="truenas:read"`; resp.StatusCode != 401 || resp.Header.Get("WWW-Authenticate") != want {
		t.Fatalf("/mcp: %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	for _, p := range []string{"/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-authorization-server"} {
		r, err := http.Get(base + p)
		if err != nil || r.StatusCode != 200 {
			t.Errorf("%s: %v %v", p, err, r)
		}
		r.Body.Close()
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("shutdown: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("no shutdown")
	}
	for _, f := range []string{"changes.db", "oauth.db"} {
		if _, err := os.Stat(filepath.Join(cfg.DataDir, f)); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}
