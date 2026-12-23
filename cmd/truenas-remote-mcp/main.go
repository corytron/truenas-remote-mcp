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
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/corytron/truenas-remote-mcp/internal/changes"
	"github.com/corytron/truenas-remote-mcp/internal/cli"
	"github.com/corytron/truenas-remote-mcp/internal/config"
	"github.com/corytron/truenas-remote-mcp/internal/datafmt"
	"github.com/corytron/truenas-remote-mcp/internal/mcp"
	"github.com/corytron/truenas-remote-mcp/internal/oauth"
	"github.com/corytron/truenas-remote-mcp/internal/passkey"
	"github.com/corytron/truenas-remote-mcp/internal/session"
	"github.com/corytron/truenas-remote-mcp/internal/truenas"
	"github.com/corytron/truenas-remote-mcp/internal/web"
)

// version, commit and date are set at build time
// (-ldflags "-X main.version=... -X main.commit=... -X main.date=...").
var (
	version = "dev"
	commit  = "unknown"
	date    = "unknown"
)

func main() {
	if handled, code := adminCommand(os.Args[1:], os.Getenv, os.Stdout, os.Stderr); handled {
		os.Exit(code)
	}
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

// adminCommand runs the offline operator commands `revoke --all` and
// `passkey reset` against the oauth database. The server must be stopped (the
// database file is locked while it runs). It reports whether args named one.
func adminCommand(args []string, getenv func(string) string, out, errOut io.Writer) (handled bool, code int) {
	dir := config.DataDirFrom(getenv)
	db := filepath.Join(dir, "oauth.db")
	var cmd func(string, io.Writer) error
	var what string
	switch {
	case len(args) == 2 && args[0] == "revoke" && args[1] == "--all":
		cmd, what = cli.RevokeAll, "revoke"
	case len(args) == 2 && args[0] == "passkey" && args[1] == "reset":
		cmd, what = cli.ResetPasskeys, "reset"
	default:
		return false, 0
	}
	// Design §7.1: never write to data from a newer format, never create the file.
	exists, err := datafmt.Check(db, dir, datafmt.Current)
	if err == nil && !exists {
		err = fmt.Errorf("no data: %s does not exist or is empty, so there is nothing to %s (is %s set to the data directory?)", db, what, config.EnvDataDir)
	}
	if err == nil {
		err = cmd(db, out)
	}
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return true, 1
	}
	return true, 0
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

// ownerParts builds the owner authenticator: the passkey one (design 3.5),
// or, with --dev-insecure-owner (loopback only, enforced by config.Load), a
// stand-in that signs the caller in. sm must already have its server-side
// store set. clientIP is the oauth rate limiter's client-IP rule (late bound).
func ownerParts(cfg config.Config, sm *session.Manager, db *bolt.DB, clientIP func(*http.Request) string, site *web.Site, log *slog.Logger) (oauth.OwnerAuthenticator, error) {
	if cfg.DevInsecureOwner {
		log.Warn("DEV INSECURE OWNER: anyone who reaches this listener is the owner; loopback only")
		return devOwner{sm: sm}, nil
	}
	u, err := url.Parse(cfg.PublicURL)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("public URL: %q", cfg.PublicURL)
	}
	return passkey.New(passkey.Config{RPID: u.Hostname(), Origin: cfg.PublicURL, Sessions: sm, Log: log, ClientIP: clientIP, Site: site}, db)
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
	tn, err := truenas.New(truenas.Config{URL: cfg.NASURL, Username: cfg.NASUser, APIKey: cfg.NASAPIKey,
		Fingerprint: cfg.NASFingerprint, Logger: log})
	if err != nil {
		return fmt.Errorf("truenas client: %w", err)
	}
	// Design §7.1: refuse newer data and migrate older data before any store opens.
	if err := datafmt.PrepareDir(cfg.DataDir, version, log); err != nil {
		return err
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
	ss, err := session.NewBoltStore(ostore.DB())
	if err != nil {
		return fmt.Errorf("session store: %w", err)
	}
	sm.SetStore(ss)
	// The owner pages' layout and status strip (design §3.4): only what the
	// server already knows.
	site := &web.Site{Version: version, AppUpdates: cfg.AppUpdates, NAS: func() bool { return tn.Status().Connected }}
	if u, err := url.Parse(cfg.PublicURL); err == nil {
		site.Host = u.Hostname()
	}
	var as *oauth.Server
	owner, err := ownerParts(cfg, sm, ostore.DB(), func(r *http.Request) string { return as.RateLimiter().ClientIP(r) }, site, log)
	if err != nil {
		return err
	}

	clients := oauth.DefaultClients()
	for _, id := range cfg.ExtraClients {
		clients = append(clients, oauth.AllowedClient{ID: id})
	}
	var extraScopes []string
	if cfg.SystemLogs { // D36: get_system_logs and its scope exist only when enabled
		extraScopes = append(extraScopes, oauth.ScopeSystemLogs)
		log.Warn("system logs enabled: get_system_logs may read kernel, system and VM logs (redacted, capped)", "scope", oauth.ScopeSystemLogs, "dir", cfg.HostLogDir)
		if st, err := os.Stat(cfg.HostLogDir); err != nil || !st.IsDir() {
			log.Warn("host log directory not found: get_system_logs sources kernel and system will answer not_configured; mount /var/log read-only there and add group 4 (source vm still works)", "dir", cfg.HostLogDir)
		}
	} else {
		log.Info("system logs disabled (set " + config.EnvSystemLogs + "=true to enable get_system_logs)")
	}
	var vmControl, vmManage mcp.VMWriter
	if cfg.VMControl { // D37
		vmControl = tn
		extraScopes = append(extraScopes, oauth.ScopeVMsControl)
		log.Warn("VM control enabled: control_vm may start, stop, restart, suspend, resume and power off VMs (needs the VM_DEVICE_WRITE role)", "scope", oauth.ScopeVMsControl)
	} else {
		log.Info("VM control disabled (set " + config.EnvVMControl + "=true to enable control_vm)")
	}
	if cfg.VMManage { // D37
		vmManage = tn
		extraScopes = append(extraScopes, oauth.ScopeVMsManage)
		log.Warn("VM management enabled: the VM tools may create, change, clone and delete VMs, their disks and devices (needs the VM_DEVICE_WRITE role)", "scope", oauth.ScopeVMsManage)
	} else {
		log.Info("VM management disabled (set " + config.EnvVMManage + "=true to enable edit_vm and the other VM tools)")
	}
	scopes := oauth.ScopesFor(cfg.AppUpdates, cfg.AppLogs, cfg.AppControl, extraScopes...)
	var updater mcp.Updater
	var logs mcp.LogReader
	if cfg.AppLogs { // D32: get_app_logs and its scope exist only when enabled
		logs = tn
		log.Warn("app logs enabled: get_app_logs may read container logs (redacted, capped)", "scope", oauth.ScopeAppsLogs)
	} else {
		log.Info("app logs disabled (set " + config.EnvAppLogs + "=true to enable get_app_logs)")
	}
	var control mcp.Controller
	if cfg.AppControl { // D32: control_app and its scope exist only when enabled
		control = tn
		log.Warn("app control enabled: control_app may call app.start, app.stop and app.redeploy", "scope", oauth.ScopeAppsControl, "parallel", cfg.ControlConcurrency)
	} else {
		log.Info("app control disabled (set " + config.EnvAppControl + "=true to enable control_app)")
	}
	if cfg.AppUpdates { // D27: update_app and its scope exist only when enabled
		updater = tn
		log.Warn("app updates enabled: update_app may call app.upgrade and app.pull_images", "scope", oauth.ScopeAppsUpdate, "parallel", cfg.UpdateConcurrency)
	} else {
		log.Info("app updates disabled (set " + config.EnvAppUpdates + "=true to enable update_app)")
	}
	as, err = oauth.New(oauth.Config{
		Issuer: cfg.Issuer(), Resource: cfg.Resource(), Scopes: scopes, Store: ostore, Owner: owner, Sessions: sm,
		CIMD: oauth.CIMDConfig{Clients: clients}, TrustedProxyHeader: cfg.ProxyHeader, TrustedProxyCIDRs: cfg.ProxyCIDRs, Log: log, Site: site,
	})
	if err != nil {
		return fmt.Errorf("oauth: %w", err)
	}
	mcpH, err := mcp.Handler(mcp.Options{Source: tn, Journal: store, Capacity: store, Verify: as.Verify,
		Resource: cfg.Resource(), Version: version, Log: log, Updater: updater, Logs: logs, Control: control, SelfApp: cfg.SelfApp, VMControl: vmControl, VMManage: vmManage,
		SystemLogs: cfg.SystemLogs, HostLogDir: cfg.HostLogDir, TZ: cfg.TZ,
		UpdateConcurrency: cfg.UpdateConcurrency, ControlConcurrency: cfg.ControlConcurrency})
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
	for _, p := range web.AssetPaths() {
		mux.Handle(p, web.AssetHandler())
	}
	ah := as.Handler()
	for _, p := range []string{"/.well-known/", "/authorize", "/consent", "/login/", "/sessions", "/sessions/", "/token", "/revoke"} {
		mux.Handle(p, ah)
	}

	srv := &http.Server{Addr: cfg.Listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: mcp.DefaultResponseWait + 10*time.Second, IdleTimeout: 120 * time.Second}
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
	log.Info("listening", "addr", ln.Addr().String(), "version", version, "commit", commit, "built", date, "resource", cfg.Resource())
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
