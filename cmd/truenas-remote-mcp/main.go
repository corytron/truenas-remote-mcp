// Command truenas-remote-mcp is the remote MCP server for TrueNAS SCALE
// (docs/design.md). One http.Server carries /mcp, the OAuth endpoints and
// the loopback health check.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/changes"
	"github.com/corytron/truenas-remote-mcp/internal/config"
	"github.com/corytron/truenas-remote-mcp/internal/mcp"
	"github.com/corytron/truenas-remote-mcp/internal/oauth"
	"github.com/corytron/truenas-remote-mcp/internal/session"
	"github.com/corytron/truenas-remote-mcp/internal/truenas"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

func main() {
	cfg, err := config.Load(os.Args[1:], os.Getenv, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "configuration error:", err)
		os.Exit(2)
	}
	if cfg.Healthcheck {
		os.Exit(healthcheck(cfg.Listen))
	}
	log := newLogger(cfg.LogLevel)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg, log, nil); err != nil {
		log.Error("exiting", "err", err)
		os.Exit(1)
	}
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level))
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}

// healthcheck is the container's HEALTHCHECK: GET /healthz on loopback.
func healthcheck(listen string) int {
	_, port, found := lastColon(listen)
	if !found {
		port = "8080"
	}
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func lastColon(s string) (host, port string, ok bool) {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == ':' {
			return s[:i], s[i+1:], true
		}
	}
	return "", "", false
}

// ownerParts builds the owner authenticator and any extra routes it needs.
//
// TODO(#5): plug the real passkey OwnerAuthenticator here (internal/passkey),
// plus its /login/* ceremony routes and /sessions as the returned handler.
// Until then a production start is refused; --dev-insecure-owner (loopback
// only, enforced by config.Load) uses a stand-in that signs the caller in.
func ownerParts(cfg config.Config, sm *session.Manager, log *slog.Logger) (oauth.OwnerAuthenticator, http.Handler, error) {
	if !cfg.DevInsecureOwner {
		return nil, nil, errors.New("no owner authenticator is built in yet (passkey, #5): refusing to start; use --dev-insecure-owner on loopback for development")
	}
	log.Warn("DEV INSECURE OWNER: anyone who reaches this listener is the owner; loopback only")
	return devOwner{sm: sm}, nil, nil
}

// devOwner signs every caller in. It exists only behind --dev-insecure-owner.
type devOwner struct{ sm *session.Manager }

func (d devOwner) Begin(w http.ResponseWriter, r *http.Request, returnTo string) {
	d.sm.Issue(w)
	http.Redirect(w, r, returnTo, http.StatusSeeOther)
}
func (d devOwner) Finish(w http.ResponseWriter, r *http.Request) (string, error) {
	d.sm.Issue(w)
	return "/", nil
}
func (d devOwner) SignedIn(r *http.Request) (session.Session, bool) { return d.sm.Get(r) }

// run builds everything and serves until ctx ends. ready, if non-nil,
// receives the bound address once the listener is up (tests).
func run(ctx context.Context, cfg config.Config, log *slog.Logger, ready chan<- string) error {
	sm, err := session.NewManager(cfg.SessionKey, 30*time.Minute)
	if err != nil {
		return err
	}
	owner, ownerRoutes, err := ownerParts(cfg, sm, log)
	if err != nil {
		return err
	}

	tn, err := truenas.New(truenas.Config{URL: cfg.NASURL, Username: cfg.NASUser, APIKey: cfg.NASAPIKey,
		Fingerprint: cfg.NASFingerprint, Logger: log})
	if err != nil {
		return fmt.Errorf("truenas client: %w", err)
	}
	store, err := changes.Open(filepath.Join(cfg.DataDir, "changes.db"), cfg.CursorKey, changes.Options{})
	if err != nil {
		return fmt.Errorf("change store: %w", err)
	}
	defer store.Close()
	ostore, err := oauth.OpenBoltStore(filepath.Join(cfg.DataDir, "oauth.db"))
	if err != nil {
		return fmt.Errorf("oauth store: %w", err)
	}
	defer ostore.Close()

	clients := oauth.DefaultClients()
	for _, id := range cfg.ExtraClients {
		clients = append(clients, oauth.AllowedClient{ID: id})
	}
	as, err := oauth.New(oauth.Config{
		Issuer: cfg.Issuer(), Resource: cfg.Resource(), Store: ostore, Owner: owner, Sessions: sm,
		CIMD: oauth.CIMDConfig{Clients: clients}, TrustedProxyHeader: cfg.ProxyHeader, TrustedProxyCIDRs: cfg.ProxyCIDRs, Log: log,
	})
	if err != nil {
		return fmt.Errorf("oauth: %w", err)
	}
	mcpH, err := mcp.Handler(mcp.Options{Source: tn, Journal: store, Verify: as.Verify,
		Resource: cfg.Resource(), Version: version, Log: log})
	if err != nil {
		return fmt.Errorf("mcp: %w", err)
	}

	mux := http.NewServeMux()
	mux.Handle("/mcp", mcpH)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		// Liveness only: a NAS outage must not restart the container.
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"ok","nas_connected":%t}`, tn.Status().Connected)
	})
	if ownerRoutes != nil {
		mux.Handle("/", ownerRoutes) // TODO(#5): /login/*, /sessions
	}
	mux.Handle("/.well-known/", as.Handler())
	mux.Handle("/authorize", as.Handler())
	mux.Handle("/consent", as.Handler())
	mux.Handle("/login/finish", as.Handler())
	mux.Handle("/token", as.Handler())
	mux.Handle("/revoke", as.Handler())

	srv := &http.Server{Addr: cfg.Listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second}
	ln, err := listen(cfg.Listen)
	if err != nil {
		return err
	}

	bg, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{}, 3)
	go func() { _ = tn.Run(bg); done <- struct{}{} }()
	go func() { as.Run(bg); done <- struct{}{} }()
	tracker := &changes.Tracker{Store: store, Source: tn, Log: log}
	go func() { tracker.Run(bg, cfg.PollInterval); done <- struct{}{} }()

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	log.Info("listening", "addr", ln.Addr().String(), "version", version, "resource", cfg.Resource())
	if ready != nil {
		ready <- ln.Addr().String()
	}

	select {
	case err = <-errc:
	case <-ctx.Done():
		log.Info("shutting down")
		sctx, c := context.WithTimeout(context.Background(), 15*time.Second)
		err = srv.Shutdown(sctx)
		c()
	}
	cancel()
	for i := 0; i < 3; i++ {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			log.Warn("background task did not stop in time")
			return err
		}
	}
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}
