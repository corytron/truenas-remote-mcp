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
	"github.com/corytron/truenas-remote-mcp/internal/datafmt"
	"github.com/corytron/truenas-remote-mcp/internal/oauth"
	"github.com/corytron/truenas-remote-mcp/test/fake"
)

func testConfig(t *testing.T, s *fake.Server) config.Config {
	return config.Config{
		Listen: "127.0.0.1:0", PublicURL: "https://mcp.example.net", NASURL: s.URL(), NASUser: s.Username(), NASAPIKey: s.APIKey(),
		NASFingerprint: s.Fingerprint(), DataDir: t.TempDir(), CursorKey: []byte(strings.Repeat("c", 16)),
		SessionKey: []byte(strings.Repeat("s", 32)), PollInterval: time.Second, LogLevel: "info",
	}
}

func TestProductionOwnerIsPasskey(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	cfg := testConfig(t, s)
	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan string, 1), make(chan error, 1)
	go func() { done <- run(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), ready) }()
	base := "http://" + <-ready
	resp, err := http.Get(base + "/sessions")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(body), "Set up your passkey") {
		t.Fatalf("/sessions = %d %q", resp.StatusCode, body)
	}
	cancel()
	<-done
}

func TestAdminCommands(t *testing.T) {
	dir := t.TempDir()
	getenv := func(string) string { return dir }
	var out, errOut strings.Builder
	db := filepath.Join(dir, "oauth.db")
	// A missing file: nothing to do, exit 1, and the file is not created.
	for _, args := range [][]string{{"revoke", "--all"}, {"passkey", "reset"}} {
		errOut.Reset()
		if handled, code := adminCommand(args, getenv, &out, &errOut); !handled || code != 1 || !strings.Contains(errOut.String(), "nothing to") {
			t.Fatalf("%v on a missing file: handled=%v code=%d %q", args, handled, code, errOut.String())
		}
		if _, err := os.Stat(db); !os.IsNotExist(err) {
			t.Fatalf("%v created oauth.db", args)
		}
	}
	st, err := oauth.OpenBoltStore(db)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	for _, args := range [][]string{{"revoke", "--all"}, {"passkey", "reset"}} {
		if handled, code := adminCommand(args, getenv, &out, &errOut); !handled || code != 0 {
			t.Fatalf("%v: handled=%v code=%d %s", args, handled, code, errOut.String())
		}
	}
	// Data from a newer format: refused, file unchanged.
	if err := datafmt.Stamp(db, datafmt.Meta{Format: datafmt.Current + 1, App: "v99"}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(db)
	for _, args := range [][]string{{"revoke", "--all"}, {"passkey", "reset"}} {
		errOut.Reset()
		if _, code := adminCommand(args, getenv, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "this build reads up to") {
			t.Fatalf("%v on newer data: code=%d %q", args, code, errOut.String())
		}
	}
	if after, _ := os.ReadFile(db); string(after) != string(before) {
		t.Fatal("an admin command wrote to newer data")
	}
	if handled, _ := adminCommand([]string{"healthcheck"}, getenv, &out, &errOut); handled {
		t.Fatal("healthcheck must not be an admin command")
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
