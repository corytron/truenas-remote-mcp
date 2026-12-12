// Command truenas-remote-mcp is the remote MCP server for TrueNAS SCALE
// (docs/design.md). One http.Server carries /mcp, the OAuth endpoints and
// the loopback health check.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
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
	cfg, err := config.Load(os.Args[1:], os.Getenv, nil, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "configuration error:", err)
		os.Exit(2)
	}
	if cfg.Healthcheck {
		os.Exit(healthcheck(cfg.Listen))
	}
	log := newLogger(cfg.LogLevel)
	for _, w := range cfg.Warnings {
		log.Warn(w)
	}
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
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		host, port = "", "8080"
	}
	if ip, err := netip.ParseAddr(host); err != nil || !ip.IsLoopback() {
		host = "127.0.0.1"
	}
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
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
		// Liveness only: a NAS outage must not restart the container, and no
		// state is shown on an unauthenticated route.
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"status":"ok"}`)
	})
	if ownerRoutes != nil {
		mux.Handle("/", ownerRoutes) // TODO(#5): /login/*, /sessions
	}
	ah := as.Handler()
	for _, p := range []string{"/.well-known/", "/authorize", "/consent", "/login/finish", "/token", "/revoke"} {
		mux.Handle(p, ah)
	}

	srv := &http.Server{Addr: cfg.Listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	// The guard in config.Load looks at the string; check what was bound.
	if cfg.DevInsecureOwner && !config.IsLoopbackAddr(ln.Addr().String()) {
		ln.Close()
		return fmt.Errorf("--dev-insecure-owner: bound to %s, which is not loopback", ln.Addr())
	}

	bg, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{}, 3)
	task := func(name string, f func()) {
		go func() {
			f()
			if bg.Err() == nil {
				log.Error("background task exited early", "task", name)
			}
			done <- struct{}{}
		}()
	}
	tracker := &changes.Tracker{Store: store, Source: tn, Log: log}
	task("truenas client", func() { _ = tn.Run(bg) })
	task("oauth purge", func() { as.Run(bg) })
	task("change tracker", func() { tracker.Run(bg, cfg.PollInterval) })

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	log.Info("listening", "addr", ln.Addr().String(), "version", version, "resource", cfg.Resource())
	if ready != nil {
		ready <- ln.Addr().String()
	}

	select {
	case err = <-errc:
	case <-ctx.Done():
		err = nil
	}
	// One budget for draining requests and stopping the background tasks.
	log.Info("shutting down")
	sctx, c := context.WithTimeout(context.Background(), shutdownBudget)
	defer c()
	if serr := srv.Shutdown(sctx); err == nil {
		err = serr
	}
	cancel()
	for i := 0; i < 3; i++ {
		select {
		case <-done:
		case <-sctx.Done():
			log.Warn("background tasks did not stop in time")
			return err
		}
	}
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

// shutdownBudget covers draining and background tasks together; compose sets
// stop_grace_period above it (design §7).
const shutdownBudget = 10 * time.Second
