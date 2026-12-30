package mcp

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/oauth"
	"github.com/corytron/truenas-remote-mcp/internal/web"
	"github.com/modelcontextprotocol/go-sdk/auth"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// RequiredScope is the scope /mcp demands (a token with only offline_access
// is refused with 403 insufficient_scope).
const RequiredScope = "truenas:read"

// Options configures Handler.
type Options struct {
	Source  Source
	Journal Journal
	// Capacity feeds the get_pools forecast (D32); nil omits it.
	Capacity Capacity
	// Verify checks an access token (oauth.Server.Verify).
	Verify func(token string) (oauth.TokenInfo, error)
	// Resource is the exact MCP URL, e.g. https://mcp.example.net/mcp. A token
	// whose audience differs is refused here as well as in Verify.
	Resource string
	// MetadataURL is the RFC 9728 document named in the 401 challenge.
	// Empty means derive it from Resource (design §3.1).
	MetadataURL string
	Version     string
	PageSize    int // default DefaultPageSize
	Log         *slog.Logger

	// Updater turns on update_app (D27); nil means the tool is not listed.
	Updater Updater
	// UpdateTimeout bounds the wait for an update job (default 25 min).
	// UpdateWait is how long a confirmed update_app waits for its batch
	// (default 20 s, D38). ResponseWait is how long control_app and the VM
	// tools wait before returning RUNNING (default 80 s). JobPoll is the job
	// polling interval (default 5 s).
	UpdateTimeout, UpdateWait, ResponseWait, JobPoll time.Duration
	// Logs turns on get_app_logs (D32); nil means the tool is not listed.
	// SelfApp is the server's own app name, which it refuses. LogQuiet and
	// LogTotal are the collection limits (default 2 s and 10 s).
	Logs               LogReader
	SelfApp            string
	LogQuiet, LogTotal time.Duration
	// Control turns on control_app (D32); nil means the tool is not listed.
	// ControlTimeout bounds the wait for its job (default 10 min); the
	// response wait and job poll are shared with Updater's. It shares
	// per-app locks with update_app and refuses SelfApp.
	Control        Controller
	ControlTimeout time.Duration
	// UpdateConcurrency and ControlConcurrency cap the apps updated, and the
	// apps started, stopped or redeployed, at once (D33; defaults 1 and 8).
	// Apps share per-app locks across both tools.
	UpdateConcurrency, ControlConcurrency int
	// VMControl turns on control_vm and VMManage the VM management tools
	// (D37); nil means not listed. They share one lock per VM, apart from the
	// app locks, and the response wait and job poll above.
	VMControl, VMManage VMWriter
	// SystemLogs turns on get_system_logs (D36); HostLogDir is the read-only
	// mount of the NAS's /var/log and TZ the NAS timezone (else asked of
	// TrueNAS).
	SystemLogs bool
	HostLogDir string
	TZ         string
	// Now is the clock for certificate days_left (default time.Now).
	Now func() time.Time
}

// MetadataURLFor derives the protected-resource metadata URL for resource:
// https://host/.well-known/oauth-protected-resource/<path> (RFC 9728 §3.1).
func MetadataURLFor(resource string) (string, error) {
	u, err := url.Parse(resource)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", errors.New("mcp: resource must be an https URL")
	}
	return u.Scheme + "://" + u.Host + "/.well-known/oauth-protected-resource" + u.Path, nil
}

// Handler returns the /mcp handler: streamable HTTP behind RequireBearerToken,
// with cross-origin protection on. Mount it at the path of Options.Resource.
func Handler(o Options) (http.Handler, error) {
	if o.Source == nil || o.Journal == nil || o.Verify == nil {
		return nil, errors.New("mcp: Source, Journal and Verify are required")
	}
	if o.MetadataURL == "" {
		m, err := MetadataURLFor(o.Resource)
		if err != nil {
			return nil, err
		}
		o.MetadataURL = m
	}
	if o.PageSize <= 0 {
		o.PageSize = DefaultPageSize
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	srv := NewServer(o)
	h := sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return srv }, &sdk.StreamableHTTPOptions{
		Stateless:    true,
		JSONResponse: true,
		// The only input is a cursor.
		MaxRequestBodyBytes: 64 << 10,
		Logger:              o.Log,
	})
	verifier := func(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		ti, err := o.Verify(token)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", auth.ErrInvalidToken, err)
		}
		if subtle.ConstantTimeCompare([]byte(ti.Audience), []byte(o.Resource)) != 1 {
			return nil, fmt.Errorf("%w: wrong audience", auth.ErrInvalidToken)
		}
		return &auth.TokenInfo{Scopes: ti.Scopes, Expiration: ti.Expiration, UserID: ti.UserID,
			Extra: map[string]any{"client_id": ti.ClientID}}, nil
	}
	protected := auth.RequireBearerToken(verifier, &auth.RequireBearerTokenOptions{ResourceMetadataURL: o.MetadataURL, Scopes: []string{RequiredScope}})(h)
	return http.NewCrossOriginProtection().Handler(protected), nil
}

// NewServer builds the SDK server with the three read tools registered, and
// update_app and get_update_batch when o.Updater is set.
func NewServer(o Options) *sdk.Server {
	if o.PageSize <= 0 {
		o.PageSize = DefaultPageSize
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	t := &tools{src: o.Source, j: o.Journal, cap: o.Capacity, log: o.Log, pageSize: o.PageSize, now: o.Now}
	if t.now == nil {
		t.now = time.Now
	}
	instr := "View of one TrueNAS SCALE system: alerts, app updates, a change feed, and pool, disk, snapshot, system and app health. For a general question (what is going on, anything wrong) start with get_overview, then use the detailed tools. "
	if o.Updater != nil {
		instr += "update_app can update apps, only when the user asked for it (preview first); get_update_batch follows a confirmed batch. "
	}
	if o.Control != nil {
		instr += "control_app can start, stop or redeploy an app, only when the user asked for it (preview first). "
	}
	if o.Logs != nil {
		instr += "get_app_logs reads the newest log lines of one app. "
	}
	if o.VMControl != nil {
		instr += "control_vm can start, stop or restart a VM, only when the user asked for it (preview first). "
	}
	if o.VMManage != nil {
		instr += "edit_vm, edit_vm_device, create_vm, delete_vm and convert_vm_disk change VMs, only when the user asked for it (preview first). "
	}
	if o.SystemLogs {
		instr += "get_system_logs reads the NAS's kernel and system logs and a VM's QEMU log. "
	}
	s := sdk.NewServer(&sdk.Implementation{Name: "truenas-remote-mcp", Title: "TrueNAS", Version: o.Version,
		WebsiteURL: "https://github.com/corytron/truenas-remote-mcp", Icons: serverIcons(o.Resource)}, &sdk.ServerOptions{
		Instructions: instr + untrustedNote,
	})
	s.AddReceivingMiddleware(clientLog(o.Log), toolTiming(o.Log, t.now), toolDeadline(), toolRecovery(o.Log), hideInputValues())
	ro := func(title string) *sdk.ToolAnnotations {
		f := false
		return &sdk.ToolAnnotations{Title: title, ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: &f}
	}
	sdk.AddTool(s, &sdk.Tool{
		Name:  "list_alerts",
		Title: "List TrueNAS alerts",
		Description: "Current, non-dismissed alerts, most severe first, including TrueNAS's combined AppUpdate alert. Judge importance by level_rank (1-7):\n" + levelTable() +
			"reachable=false means the NAS link is down and lists are empty. " + untrustedShort,
		Annotations: ro("List TrueNAS alerts"),
	}, t.listAlerts)
	sdk.AddTool(s, &sdk.Tool{
		Name:        "list_app_updates",
		Title:       "List app updates",
		Description: "Installed apps with an update available. update_kind 'version' is a new catalog version, 'image' a newer container image (an app with both appears twice). " + untrustedShort,
		Annotations: ro("List app updates"),
	}, t.listAppUpdates)
	sdk.AddTool(s, &sdk.Tool{
		Name:  "get_changes",
		Title: "Get changes since last call",
		Description: "What changed (alerts, app updates, NAS reachability, health facts) since the cursor. Without a cursor it returns the current state as a baseline plus a cursor: store the cursor and pass it next time; " +
			"if has_more is true call again at once; reset=true means the baseline replaces what you hold. health_changed names a fact (type, subject, fact) with value and prev_value: no prev_value = appeared, no value = went away. " +
			"After a fresh start every current fact appears once with no prev_value: that is the starting state, not news. " + untrustedShort,
		Annotations: ro("Get changes"),
	}, t.getChanges)
	t.registerHealth(s, ro)
	locks := newAppLocks() // update_app and control_app: one job per app
	if o.Updater != nil {
		newUpdater(o, locks).register(s)
	}
	if o.Control != nil {
		c := &controlTool{c: o.Control, log: o.Log, selfApp: o.SelfApp, locks: locks, sem: make(chan struct{}, concurrency(o.ControlConcurrency, DefaultControlConcurrency)),
			timeout: o.ControlTimeout, responseWait: o.ResponseWait, poll: o.JobPoll}
		if c.timeout <= 0 {
			c.timeout = DefaultControlTimeout
		}
		if c.responseWait <= 0 {
			c.responseWait = DefaultResponseWait
		}
		if c.poll <= 0 {
			c.poll = DefaultJobPoll
		}
		c.register(s)
	}
	if o.VMControl != nil || o.VMManage != nil {
		vlocks := newAppLocks() // one lock per VM name, keyed apart from the apps
		mk := func(w VMWriter) *vmBase {
			b := &vmBase{w: w, log: o.Log, locks: vlocks, timeout: o.ControlTimeout, responseWait: o.ResponseWait, poll: o.JobPoll}
			if b.timeout <= 0 {
				b.timeout = DefaultControlTimeout
			}
			if b.responseWait <= 0 {
				b.responseWait = DefaultResponseWait
			}
			if b.poll <= 0 {
				b.poll = DefaultJobPoll
			}
			return b
		}
		if o.VMControl != nil {
			(&vmControl{vmBase: mk(o.VMControl), sem: make(chan struct{}, concurrency(o.ControlConcurrency, DefaultControlConcurrency))}).register(s)
		}
		if o.VMManage != nil {
			(&vmManage{mk(o.VMManage)}).register(s)
		}
	}
	if o.Logs != nil {
		l := &logTool{r: o.Logs, log: o.Log, selfApp: o.SelfApp, quiet: o.LogQuiet, total: o.LogTotal, selfImagePfx: SelfImagePrefix}
		if l.quiet <= 0 {
			l.quiet = LogQuiet
		}
		if l.total <= 0 {
			l.total = LogTotal
		}
		l.register(s)
	}
	if o.SystemLogs {
		sl := &sysLogTool{src: o.Source, log: o.Log, dir: o.HostLogDir, tz: o.TZ, now: t.now, sem: make(chan struct{}, 1)}
		if sl.dir == "" {
			sl.dir = "/host/log"
		}
		sl.register(s)
	}
	return s
}

// newUpdater is update_app with o's settings, or their defaults.
func newUpdater(o Options, locks *appLocks) *updater {
	u := &updater{locks: locks, sem: make(chan struct{}, concurrency(o.UpdateConcurrency, DefaultUpdateConcurrency)),
		u: o.Updater, src: o.Source, log: o.Log, timeout: o.UpdateTimeout, wait: o.UpdateWait, poll: o.JobPoll}
	if u.timeout <= 0 {
		u.timeout = DefaultUpdateTimeout
	}
	if u.wait <= 0 {
		u.wait = DefaultUpdateWait
	}
	if u.poll <= 0 {
		u.poll = DefaultJobPoll
	}
	return u
}

// concurrency is n within 1..MaxConcurrency, or def when unset.
func concurrency(n, def int) int {
	if n <= 0 {
		return def
	}
	return min(n, MaxConcurrency)
}

// serverIcons are the connector icon, same-origin with the MCP URL as the
// spec asks (#68). Empty when the resource is not an absolute https URL.
func serverIcons(resource string) []sdk.Icon {
	u, err := url.Parse(resource)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil
	}
	origin := "https://" + u.Host
	return []sdk.Icon{
		{Source: origin + web.IconURLs[0], MIMEType: "image/png", Sizes: []string{"256x256"}},
		{Source: origin + web.IconURLs[1], MIMEType: "image/png", Sizes: []string{"512x512"}},
		{Source: origin + "/favicon.svg", MIMEType: "image/svg+xml", Sizes: []string{"any"}},
	}
}
