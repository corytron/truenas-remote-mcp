// Package oauth is the minimal OAuth 2.1 authorization server that fronts the
// MCP resource (design §3). Single owner, CIMD clients only, opaque tokens
// stored as SHA-256 hashes, PKCE S256, rotating refresh tokens with family
// reuse detection. Standard-library crypto only (D9).
package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/session"
	"github.com/corytron/truenas-remote-mcp/internal/web"
)

// OwnerAuthenticator is the seam for the owner's login (passkey, part 2).
type OwnerAuthenticator interface {
	// Begin answers a request that has no owner session by starting sign-in
	// (a login page or redirect). returnTo is a local path to resume at.
	Begin(w http.ResponseWriter, r *http.Request, returnTo string)
	// Finish completes sign-in (POST /login/finish). On success it has set the
	// session cookie and returns the local path to continue at.
	Finish(w http.ResponseWriter, r *http.Request) (returnTo string, err error)
	// SignedIn reports whether r carries a valid owner session.
	SignedIn(r *http.Request) (session.Session, bool)
}

// OwnerRoutes is optionally implemented by an OwnerAuthenticator that serves
// pages of its own (the passkey sign-in page, WebAuthn ceremonies). Its
// handler is mounted under /login/ and sees the full request path.
type OwnerRoutes interface {
	Routes() http.Handler
}

// Config configures a Server.
type Config struct {
	Issuer   string // https://mcp.example.net
	Resource string // exact MCP URL, https://mcp.example.net/mcp
	Scopes   []string
	Store    Store
	Owner    OwnerAuthenticator
	Sessions *session.Manager
	CIMD     CIMDConfig
	// TrustedProxyHeader names a header set by the trusted edge that carries
	// the client IP; empty means use the TCP peer only.
	TrustedProxyHeader string
	// TrustedProxyCIDRs are the peers allowed to set that header (the VPS
	// tunnel address, for example). Required when the header is set.
	TrustedProxyCIDRs []netip.Prefix
	// RateLimit is requests per second and burst for owner paths.
	RateLimit float64
	Burst     int
	// TokenRateLimit and TokenBurst are a coarse per-IP limit for /token and
	// /revoke (defaults 20/s, burst 100: Anthropic's egress is shared).
	TokenRateLimit float64
	TokenBurst     int
	// RefreshGrace is how long the response to a refresh is replayed, in
	// memory only, to a duplicate presentation of the same token (default 10 s).
	RefreshGrace time.Duration
	AccessTTL    time.Duration // default 15 min
	CodeTTL      time.Duration // default 60 s
	Now          func() time.Time
	Log          *slog.Logger
	// Site is the shared page layout's data (version, host, status strip);
	// nil renders a plain layout.
	Site *web.Site
}

// TokenInfo describes a verified access token.
type TokenInfo struct {
	Scopes     []string
	Expiration time.Time
	UserID     string // always "owner"
	ClientID   string
	FamilyID   string
	Audience   string
}

// ErrInvalidToken is returned by Verify for any unusable token.
var ErrInvalidToken = errors.New("invalid access token")

// SessionInfo is one active grant, as listed on /sessions.
type SessionInfo struct {
	ID           string
	ClientOrigin string
	Scope        string
	Created      time.Time
	LastUsed     time.Time
	LastIP       string
}

// Server is the authorization server.
type Server struct {
	cfg     Config
	cimd    *cimdResolver
	limiter *RateLimiter
	tokLim  *RateLimiter
	refMu   sync.Mutex // serialises refresh grants (single owner, low volume)
	grace   map[string]*graceEntry
	log     *slog.Logger
	seen    sync.Map // client_id -> struct{}: consent already logged
}

// graceEntry is the in-memory replay of one refresh response. It is never
// persisted; the plaintext is zeroed when it expires.
type graceEntry struct {
	clientID string
	familyID string
	resp     tokenBytes
	expires  time.Time
	uses     int
}

type tokenBytes struct {
	access, refresh, scope []byte
	expiresIn              int
}

const graceMaxUses = 3

func (e *graceEntry) zero() {
	clear(e.resp.access)
	clear(e.resp.refresh)
}

// Scopes (design §3.3).
const (
	ScopeRead        = "truenas:read"
	ScopeAppsUpdate  = "truenas:apps:update"  // only when app updates are enabled (D27)
	ScopeAppsLogs    = "truenas:apps:logs"    // only when app logs are enabled (D32)
	ScopeAppsControl = "truenas:apps:control" // only when app control is enabled (D32)
	ScopeSystemLogs  = "truenas:system:logs"  // only when system logs are enabled (D36)
	ScopeVMsControl  = "truenas:vms:control"  // only when VM control is enabled (D37)
	ScopeVMsManage   = "truenas:vms:manage"   // only when VM management is enabled (D37)
	ScopeOffline     = "offline_access"
)

// DefaultScopes are advertised when Config.Scopes is empty.
var DefaultScopes = []string{ScopeRead, ScopeOffline}

// AppUpdateScopes are advertised when app updates are enabled (D27).
var AppUpdateScopes = []string{ScopeRead, ScopeAppsUpdate, ScopeOffline}

// ScopesFor returns the scopes to advertise for the enabled optional features.
// extra lists further optional scopes that are on (D36, D37), in order.
func ScopesFor(appUpdates, appLogs, appControl bool, extra ...string) []string {
	out := []string{ScopeRead}
	if appUpdates {
		out = append(out, ScopeAppsUpdate)
	}
	if appLogs {
		out = append(out, ScopeAppsLogs)
	}
	if appControl {
		out = append(out, ScopeAppsControl)
	}
	out = append(out, extra...)
	return append(out, ScopeOffline)
}

// optionalScope is one opt-in scope (D27, D32): its own unticked checkbox,
// offered whenever its feature is on (whatever the client requested, #65),
// granted only when ticked and on, ignored by Verify while off. Whether the
// feature is on is whether the scope is in Config.Scopes.
type optionalScope struct {
	Scope string
	Field string // form field of the checkbox
	Icon  string // sprite id
	Help  string // small print under the consent text
}

var optionalScopes = []optionalScope{
	{ScopeAppsUpdate, "allow_app_updates", "i-refresh", "Lets Claude install app updates you ask for. You can revoke this any time on Connected apps."},
	{ScopeAppsLogs, "allow_app_logs", "i-eye", "Lets Claude read recent log lines of your apps. Secret-looking values are hidden, but log text still leaves the NAS. You can revoke this any time on Connected apps."},
	{ScopeAppsControl, "allow_app_control", "i-server", "Lets Claude start, stop and redeploy an app you ask for, which can interrupt it. It cannot touch this connector's own app. You can revoke this any time on Connected apps."},
	{ScopeSystemLogs, "allow_system_logs", "i-eye", "Lets Claude read the NAS's kernel and system logs and the logs of your virtual machines. Secret-looking values are hidden, but log text still leaves the NAS. You can revoke this any time on Connected apps."},
	{ScopeVMsControl, "allow_vm_control", "i-server", "Lets Claude start, stop, restart, suspend and power off the virtual machines you ask for, which interrupts what runs in them. You can revoke this any time on Connected apps."},
	{ScopeVMsManage, "allow_vm_manage", "i-server", "Lets Claude create, change, clone and delete virtual machines and their disks and devices, and convert disk images, as you ask. Deleting a disk destroys its data and snapshots. You can revoke this any time on Connected apps."},
}

func isOptionalScope(sc string) bool {
	return slices.ContainsFunc(optionalScopes, func(o optionalScope) bool { return o.Scope == sc })
}

// scopeText is the consent page's plain-language line for each scope.
var scopeText = map[string]string{
	ScopeRead:        "Read TrueNAS alerts and app updates",
	ScopeAppsUpdate:  "Update installed apps (this can restart apps)",
	ScopeAppsLogs:    "Read app logs (log text leaves the NAS)",
	ScopeAppsControl: "Start, stop and redeploy apps",
	ScopeSystemLogs:  "Read system and VM logs (log text leaves the NAS)",
	ScopeVMsControl:  "Start, stop and restart virtual machines",
	ScopeVMsManage:   "Create, change and delete virtual machines and their disks",
	ScopeOffline:     "Stay connected (refresh tokens)",
}

// New validates cfg and returns a Server.
func New(cfg Config) (*Server, error) {
	if cfg.Store == nil || cfg.Owner == nil || cfg.Sessions == nil {
		return nil, errors.New("oauth: Store, Owner and Sessions are required")
	}
	if !cfg.Sessions.HasStore() {
		return nil, errors.New("oauth: Sessions needs a server-side store (SetStore) so sign-out can revoke")
	}
	iu, err := url.Parse(cfg.Issuer)
	if err != nil || iu.Scheme != "https" || iu.Host == "" || iu.Path != "" {
		return nil, errors.New("oauth: Issuer must be an https origin without a path")
	}
	ru, err := url.Parse(cfg.Resource)
	if err != nil || ru.Scheme != "https" || ru.Host == "" || ru.Fragment != "" || ru.RawQuery != "" {
		return nil, errors.New("oauth: Resource must be an https URL")
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = DefaultScopes
	}
	if cfg.AccessTTL == 0 {
		cfg.AccessTTL = 15 * time.Minute
	}
	if cfg.CodeTTL == 0 {
		cfg.CodeTTL = 60 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.RateLimit == 0 {
		cfg.RateLimit, cfg.Burst = 2, 20
	}
	if cfg.TrustedProxyHeader != "" && len(cfg.TrustedProxyCIDRs) == 0 {
		return nil, errors.New("oauth: TrustedProxyHeader requires TrustedProxyCIDRs")
	}
	if cfg.TokenRateLimit == 0 {
		cfg.TokenRateLimit, cfg.TokenBurst = 20, 100
	}
	if cfg.RefreshGrace == 0 {
		cfg.RefreshGrace = 10 * time.Second
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	cfg.CIMD.Now = cfg.Now
	s := &Server{cfg: cfg, grace: map[string]*graceEntry{}, cimd: newCIMDResolver(cfg.CIMD), log: cfg.Log,
		limiter: NewRateLimiter(cfg.RateLimit, cfg.Burst, cfg.TrustedProxyHeader, cfg.TrustedProxyCIDRs),
		tokLim:  NewRateLimiter(cfg.TokenRateLimit, cfg.TokenBurst, cfg.TrustedProxyHeader, cfg.TrustedProxyCIDRs)}
	s.limiter.now, s.tokLim.now = cfg.Now, cfg.Now
	return s, nil
}

// Handler returns the router for every endpoint this package owns. Part 2
// adds /login/* ceremony routes and /sessions on top of it.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", s.handlePRM)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", s.handlePRM)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.handleMetadata)
	mux.Handle("GET /authorize", s.limiter.Middleware(http.HandlerFunc(s.handleAuthorize)))
	mux.Handle("POST /consent", s.limiter.Middleware(http.HandlerFunc(s.handleConsent)))
	mux.Handle("POST /login/finish", s.limiter.Middleware(http.HandlerFunc(s.handleLoginFinish)))
	// Owner pages: the authenticator's own routes (login page, ceremonies) and
	// the /sessions page. "POST /login/finish" above is more specific.
	if or, ok := s.cfg.Owner.(OwnerRoutes); ok {
		mux.Handle("/login/", s.limiter.Middleware(or.Routes()))
	}
	s.mountSessions(mux)
	mux.Handle("POST /token", s.tokLim.Middleware(http.HandlerFunc(s.handleToken)))
	mux.Handle("POST /revoke", s.tokLim.Middleware(http.HandlerFunc(s.handleRevoke)))
	return mux
}

// Run purges expired codes and access tokens every minute until ctx ends.
func (s *Server) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.cfg.Store.Purge(s.cfg.Now()); err != nil {
				s.log.Error("oauth: purge", "err", err)
			}
		}
	}
}

// RateLimiter exposes the owner-path limiter so part 2's routes share it.
func (s *Server) RateLimiter() *RateLimiter { return s.limiter }

// ---- errors and helpers ----

type oauthError struct {
	Code, Desc string
	// Fatal errors are shown to the user and never redirected (the client or
	// redirect_uri is not trustworthy yet).
	Fatal bool
}

func (e *oauthError) Error() string { return e.Code + ": " + e.Desc }

func oerr(code, desc string) *oauthError { return &oauthError{Code: code, Desc: desc} }
func fatal(desc string) *oauthError {
	return &oauthError{Code: "invalid_request", Desc: desc, Fatal: true}
}

func randToken() string {
	var b [32]byte // 256 bits
	if _, err := rand.Read(b[:]); err != nil {
		panic("oauth: crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func randID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("oauth: crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func tokenError(w http.ResponseWriter, e *oauthError) {
	status := http.StatusBadRequest
	if e.Code == "server_error" {
		status = http.StatusInternalServerError
	}
	writeJSON(w, status, map[string]string{"error": e.Code, "error_description": e.Desc})
}

// singleValues rejects repeated parameters (RFC 6749 section 3.1).
func singleValues(v url.Values) (map[string]string, *oauthError) {
	out := make(map[string]string, len(v))
	for k, vs := range v {
		if len(vs) > 1 {
			return nil, oerr("invalid_request", "repeated parameter "+k)
		}
		out[k] = vs[0]
	}
	return out, nil
}

// ---- metadata ----

func (s *Server) handlePRM(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 s.cfg.Resource,
		"authorization_servers":    []string{s.cfg.Issuer},
		"scopes_supported":         s.cfg.Scopes,
		"bearer_methods_supported": []string{"header"},
	})
}

func (s *Server) handleMetadata(w http.ResponseWriter, r *http.Request) {
	iss := s.cfg.Issuer
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                         iss,
		"authorization_endpoint":                         iss + "/authorize",
		"token_endpoint":                                 iss + "/token",
		"revocation_endpoint":                            iss + "/revoke",
		"code_challenge_methods_supported":               []string{"S256"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"response_types_supported":                       []string{"code"},
		"token_endpoint_auth_methods_supported":          []string{"none"},
		"revocation_endpoint_auth_methods_supported":     []string{"none"},
		"client_id_metadata_document_supported":          true,
		"authorization_response_iss_parameter_supported": true,
		"scopes_supported":                               s.cfg.Scopes,
	})
}

// ---- /authorize ----

type authRequest struct {
	ClientID, RedirectURI, Challenge, State, Resource string
	Scopes                                            []string
}

var challengeRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
var verifierRE = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

// parseAuthorize does the syntactic checks on authorization parameters. The
// returned error is Fatal when client_id or redirect_uri is unusable.
func (s *Server) parseAuthorize(v url.Values) (authRequest, *oauthError) {
	p, e := singleValues(v)
	if e != nil {
		e.Fatal = true
		return authRequest{}, e
	}
	req := authRequest{ClientID: p["client_id"], RedirectURI: p["redirect_uri"], State: p["state"]}
	if req.ClientID == "" || req.RedirectURI == "" {
		return req, fatal("client_id and redirect_uri are required")
	}
	if _, err := parseRedirectURI(req.RedirectURI); err != nil {
		return req, fatal(err.Error())
	}
	if p["response_type"] != "code" {
		return req, oerr("unsupported_response_type", "response_type must be code")
	}
	if len(req.State) > 512 || strings.ContainsFunc(req.State, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return req, oerr("invalid_request", "bad state")
	}
	if p["code_challenge_method"] != "S256" {
		return req, oerr("invalid_request", "code_challenge_method must be S256")
	}
	if req.Challenge = p["code_challenge"]; !challengeRE.MatchString(req.Challenge) {
		return req, oerr("invalid_request", "code_challenge missing or malformed")
	}
	req.Resource = p["resource"]
	if req.Resource == "" {
		req.Resource = s.cfg.Resource
	} else if req.Resource != s.cfg.Resource {
		return req, oerr("invalid_target", "unknown resource")
	}
	scopes, err := s.parseScope(p["scope"])
	if err != nil {
		return req, err
	}
	req.Scopes = scopes
	return req, nil
}

func (s *Server) parseScope(raw string) ([]string, *oauthError) {
	if strings.TrimSpace(raw) == "" {
		// No scope requested: every advertised resource scope (not
		// offline_access, which is implied). The consent page lists them.
		var out []string
		for _, sc := range s.cfg.Scopes {
			if sc != ScopeOffline {
				out = append(out, sc)
			}
		}
		return out, nil
	}
	var out []string
	for _, sc := range strings.Fields(raw) {
		if !slices.Contains(s.cfg.Scopes, sc) {
			return nil, oerr("invalid_scope", "unknown scope")
		}
		if !slices.Contains(out, sc) {
			out = append(out, sc)
		}
	}
	return out, nil
}

// validate runs the full /authorize validation, including CIMD resolution.
func (s *Server) validate(ctx context.Context, v url.Values) (authRequest, Client, *oauthError) {
	req, perr := s.parseAuthorize(v)
	if perr != nil && perr.Fatal {
		return req, Client{}, perr
	}
	c, err := s.cimd.Resolve(ctx, req.ClientID)
	if err != nil {
		s.log.Info("oauth: client rejected", "client_id", req.ClientID, "err", err)
		return req, Client{}, fatal("unknown or invalid client")
	}
	if !redirectMatches(c.RedirectURIs, req.RedirectURI) {
		return req, c, fatal("redirect_uri does not match the client's registered redirect URIs")
	}
	return req, c, perr
}

func redirectError(w http.ResponseWriter, r *http.Request, req authRequest, iss string, e *oauthError) {
	u, _ := url.Parse(req.RedirectURI)
	q := u.Query()
	q.Set("error", e.Code)
	q.Set("error_description", e.Desc)
	if req.State != "" {
		q.Set("state", req.State)
	}
	q.Set("iss", iss)
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func pageHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; "+web.CSPAssets+"; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
}

func (s *Server) errorPage(w http.ResponseWriter, e *oauthError) {
	pageHeaders(w)
	w.WriteHeader(http.StatusBadRequest)
	_ = s.cfg.Site.Render(w, "error", e.Desc, false)
}

type consentScope struct{ Name, Text string }

// consentOpt is one optional checkbox on the consent page.
type consentOpt struct{ Name, Text, Field, Icon, Help string }

// consentScopes lists the requested scopes that are always granted; optional
// scopes are never listed, they are checkboxes (see optionalScope).
func consentScopes(scopes []string) []consentScope {
	out := make([]consentScope, 0, len(scopes))
	for _, sc := range scopes {
		if isOptionalScope(sc) {
			continue
		}
		t := scopeText[sc]
		if t == "" {
			t = sc
		}
		out = append(out, consentScope{sc, t})
	}
	return out
}

// offeredOptional returns the optional scopes whose feature is on.
func (s *Server) offeredOptional() []optionalScope {
	var out []optionalScope
	for _, o := range optionalScopes {
		if slices.Contains(s.cfg.Scopes, o.Scope) {
			out = append(out, o)
		}
	}
	return out
}

func isOptionalField(k string) bool {
	return slices.ContainsFunc(optionalScopes, func(o optionalScope) bool { return o.Field == k })
}

func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	req, client, e := s.validate(r.Context(), r.URL.Query())
	if e != nil && e.Fatal {
		s.errorPage(w, e)
		return
	}
	if e != nil {
		redirectError(w, r, req, s.cfg.Issuer, e)
		return
	}
	sess, ok := s.cfg.Owner.SignedIn(r)
	if !ok {
		s.cfg.Owner.Begin(w, r, r.URL.RequestURI())
		return
	}
	fields := map[string]string{
		"response_type": "code", "client_id": req.ClientID, "redirect_uri": req.RedirectURI,
		"code_challenge": req.Challenge, "code_challenge_method": "S256",
		"resource": req.Resource, "state": req.State, "scope": strings.Join(req.Scopes, " "),
	}
	listed := consentScopes(req.Scopes)
	// claude.ai asks only for the scope in the 401 challenge (truenas:read),
	// so each opt-in is offered whatever was requested (#65).
	var opts []consentOpt
	for _, o := range s.offeredOptional() {
		opts = append(opts, consentOpt{o.Scope, scopeText[o.Scope], o.Field, o.Icon, o.Help})
	}
	pageHeaders(w)
	_ = s.cfg.Site.Render(w, "consent", map[string]any{
		"Origin": client.Origin, "Scopes": listed, "Optional": opts, "Fields": fields,
		"CSRF": s.cfg.Sessions.CSRFToken(sess), "Issuer": s.cfg.Issuer,
	}, false)
}

func (s *Server) handleConsent(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		s.errorPage(w, fatal("bad form"))
		return
	}
	sess, ok := s.cfg.Owner.SignedIn(r)
	if !ok {
		http.Error(w, "sign in required", http.StatusUnauthorized)
		return
	}
	if !s.cfg.Sessions.CheckCSRF(sess, r.PostForm.Get("csrf")) {
		http.Error(w, "bad CSRF token", http.StatusForbidden)
		return
	}
	v := url.Values{}
	for k, vs := range r.PostForm {
		if k != "csrf" && k != "decision" && !isOptionalField(k) {
			v[k] = vs
		}
	}
	req, client, e := s.validate(r.Context(), v)
	if e != nil && e.Fatal {
		s.errorPage(w, e)
		return
	}
	if e != nil {
		redirectError(w, r, req, s.cfg.Issuer, e)
		return
	}
	if r.PostForm.Get("decision") != "approve" {
		redirectError(w, r, req, s.cfg.Issuer, oerr("access_denied", "the owner denied the request"))
		return
	}
	// Optional scopes are granted only when their checkbox was ticked and the
	// feature is on (D27, D32), whether or not the client asked for them (#65).
	req.Scopes = slices.DeleteFunc(req.Scopes, isOptionalScope)
	for _, o := range s.offeredOptional() {
		if r.PostForm.Get(o.Field) == "1" {
			req.Scopes = append(req.Scopes, o.Scope)
		}
	}
	if _, dup := s.seen.LoadOrStore(client.ID, struct{}{}); !dup {
		// Lets the owner record the client_id (design §3.2, D26).
		s.log.Info("oauth: client approved", "client_id", client.ID, "origin", client.Origin)
	}
	code := randToken()
	err := s.cfg.Store.PutCode(CodeRecord{
		Hash: hashToken(code), FamilyID: randID(), ClientID: client.ID, RedirectURI: req.RedirectURI,
		Challenge: req.Challenge, Resource: req.Resource, Scope: strings.Join(req.Scopes, " "),
		Expires: s.cfg.Now().Add(s.cfg.CodeTTL),
	})
	if err != nil {
		s.log.Error("oauth: store code", "err", err)
		redirectError(w, r, req, s.cfg.Issuer, oerr("server_error", "internal error"))
		return
	}
	u, _ := url.Parse(req.RedirectURI)
	q := u.Query()
	q.Set("code", code)
	if req.State != "" {
		q.Set("state", req.State)
	}
	q.Set("iss", s.cfg.Issuer)
	u.RawQuery = q.Encode()
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (s *Server) handleLoginFinish(w http.ResponseWriter, r *http.Request) {
	to, err := s.cfg.Owner.Finish(w, r)
	if err != nil {
		s.log.Info("oauth: owner login failed", "err", err)
		http.Error(w, "sign-in failed", http.StatusUnauthorized)
		return
	}
	to = safeLocalPath(to)
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// safeLocalPath returns to if it is a plain local path (no scheme, host,
// control characters or backslashes, one leading slash), else "/". Browsers
// strip tabs and newlines from URLs, so those must never reach a Location.
func safeLocalPath(to string) string {
	if to == "" || strings.ContainsFunc(to, func(r rune) bool { return r < 0x20 || r == 0x7f || r == '\\' }) {
		return "/"
	}
	u, err := url.Parse(to)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil ||
		!strings.HasPrefix(to, "/") || strings.HasPrefix(to, "//") || strings.HasPrefix(u.Path, "//") {
		return "/"
	}
	return to
}

// ---- /token ----

const maxFormBytes = 16 << 10

// parseTokenForm parses a form-encoded body, rejecting repeats.
func parseTokenForm(body string) (map[string]string, *oauthError) {
	v, err := url.ParseQuery(body)
	if err != nil {
		return nil, oerr("invalid_request", "malformed form body")
	}
	return singleValues(v)
}

func (s *Server) readForm(w http.ResponseWriter, r *http.Request) (map[string]string, *oauthError) {
	if mt, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";"); !strings.EqualFold(strings.TrimSpace(mt), "application/x-www-form-urlencoded") {
		return nil, oerr("invalid_request", "content type must be application/x-www-form-urlencoded")
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxFormBytes))
	if err != nil {
		return nil, oerr("invalid_request", "unreadable or oversized body")
	}
	return parseTokenForm(string(b))
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	p, e := s.readForm(w, r)
	if e != nil {
		tokenError(w, e)
		return
	}
	ip := clientIP(r, s.cfg.TrustedProxyHeader, s.cfg.TrustedProxyCIDRs)
	var resp *tokenResponse
	switch p["grant_type"] {
	case "authorization_code":
		resp, e = s.grantCode(p, ip)
	case "refresh_token":
		resp, e = s.grantRefresh(p, ip)
	default:
		e = oerr("unsupported_grant_type", "grant_type must be authorization_code or refresh_token")
	}
	if e != nil {
		tokenError(w, e)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) mint(familyID, clientID, scope string) (AccessRecord, string, RefreshRecord, string, tokenResponse) {
	at, rt := randToken(), randToken()
	acc := AccessRecord{Hash: hashToken(at), FamilyID: familyID, ClientID: clientID,
		Audience: s.cfg.Resource, Scope: scope, Expires: s.cfg.Now().Add(s.cfg.AccessTTL)}
	ref := RefreshRecord{Hash: hashToken(rt), FamilyID: familyID}
	return acc, at, ref, rt, tokenResponse{AccessToken: at, TokenType: "Bearer",
		ExpiresIn: int(s.cfg.AccessTTL / time.Second), RefreshToken: rt, Scope: scope}
}

var errInternal = oerr("server_error", "internal error")

func (s *Server) grantCode(p map[string]string, ip string) (*tokenResponse, *oauthError) {
	code, verifier := p["code"], p["code_verifier"]
	if code == "" || p["redirect_uri"] == "" || p["client_id"] == "" || !verifierRE.MatchString(verifier) {
		return nil, oerr("invalid_request", "code, redirect_uri, client_id and a valid code_verifier are required")
	}
	rec, found, reused, err := s.cfg.Store.TakeCode(hashToken(code))
	if err != nil {
		s.log.Error("oauth: take code", "err", err)
		return nil, errInternal
	}
	bad := oerr("invalid_grant", "authorization code is invalid")
	if !found {
		return nil, bad
	}
	if reused { // the store has revoked whatever the first use created
		s.log.Warn("oauth: authorization code replayed; family revoked", "family", rec.FamilyID)
		return nil, bad
	}
	sum := sha256.Sum256([]byte(verifier))
	pkceOK := subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(rec.Challenge)) == 1
	if s.cfg.Now().After(rec.Expires) || p["client_id"] != rec.ClientID || p["redirect_uri"] != rec.RedirectURI || !pkceOK {
		return nil, bad
	}
	if res := p["resource"]; res != "" && res != rec.Resource {
		return nil, oerr("invalid_target", "resource does not match the authorization")
	}
	origin := ""
	if u, err := url.Parse(rec.ClientID); err == nil {
		origin = u.Host
	}
	now := s.cfg.Now()
	acc, _, ref, _, resp := s.mint(rec.FamilyID, rec.ClientID, rec.Scope)
	fam := Family{ID: rec.FamilyID, ClientID: rec.ClientID, ClientOrigin: origin, Scope: rec.Scope,
		Resource: rec.Resource, Created: now, LastUsed: now, LastIP: ip}
	if err := s.cfg.Store.PutGrant(rec.Hash, fam, ref, acc); errors.Is(err, ErrCodeRevoked) {
		return nil, bad
	} else if err != nil {
		s.log.Error("oauth: put grant", "err", err)
		return nil, errInternal
	}
	return &resp, nil
}

func (s *Server) grantRefresh(p map[string]string, ip string) (*tokenResponse, *oauthError) {
	tok := p["refresh_token"]
	if tok == "" || p["client_id"] == "" {
		return nil, oerr("invalid_request", "refresh_token and client_id are required")
	}
	bad := oerr("invalid_grant", "refresh token is invalid")
	s.refMu.Lock()
	defer s.refMu.Unlock()
	oldHash := hashToken(tok)
	if g, ok := s.grace[oldHash]; ok {
		if s.cfg.Now().Before(g.expires) && g.uses < graceMaxUses {
			if p["client_id"] != g.clientID {
				return nil, bad
			}
			if _, live := s.family(g.familyID); !live { // revoked since (#50)
				g.zero()
				delete(s.grace, oldHash)
				return nil, bad
			}
			g.uses++
			return &tokenResponse{AccessToken: string(g.resp.access), TokenType: "Bearer",
				ExpiresIn: g.resp.expiresIn, RefreshToken: string(g.resp.refresh), Scope: string(g.resp.scope)}, nil
		}
		g.zero()
		delete(s.grace, oldHash) // expired or exhausted: falls through to reuse handling
	}
	old, ok, err := s.cfg.Store.GetRefresh(hashToken(tok))
	if err != nil {
		s.log.Error("oauth: get refresh", "err", err)
		return nil, errInternal
	}
	if !ok {
		return nil, bad
	}
	fam, ok := s.family(old.FamilyID)
	if !ok {
		return nil, bad
	}
	if p["client_id"] != fam.ClientID {
		return nil, bad
	}
	if res := p["resource"]; res != "" && res != fam.Resource {
		return nil, oerr("invalid_target", "resource does not match the authorization")
	}
	scope := fam.Scope
	// An empty scope on refresh keeps the grant (parseScope's default is for
	// /authorize and could exceed an older, narrower grant).
	if raw, has := p["scope"]; has && strings.TrimSpace(raw) != "" {
		req, perr := s.parseScope(raw)
		if perr != nil {
			return nil, perr
		}
		granted := strings.Fields(fam.Scope)
		for _, sc := range req {
			if !slices.Contains(granted, sc) {
				return nil, oerr("invalid_scope", "scope exceeds the original grant")
			}
		}
		scope = strings.Join(req, " ")
	}
	acc, _, next, _, resp := s.mint(fam.ID, fam.ClientID, scope)
	res, err := s.cfg.Store.RotateRefresh(hashToken(tok), next, acc, s.cfg.Now(), ip, 0)
	if err != nil {
		s.log.Error("oauth: rotate refresh", "err", err)
		return nil, errInternal
	}
	switch res {
	case RotateOK:
		g := &graceEntry{clientID: fam.ClientID, familyID: fam.ID, expires: s.cfg.Now().Add(s.cfg.RefreshGrace),
			resp: tokenBytes{access: []byte(resp.AccessToken), refresh: []byte(resp.RefreshToken),
				scope: []byte(resp.Scope), expiresIn: resp.ExpiresIn}}
		s.grace[oldHash] = g
		time.AfterFunc(s.cfg.RefreshGrace, func() {
			s.refMu.Lock()
			defer s.refMu.Unlock()
			g.zero()
			if s.grace[oldHash] == g {
				delete(s.grace, oldHash)
			}
		})
		return &resp, nil
	case RotateReuse:
		s.log.Warn("oauth: refresh token reuse; family revoked", "family", fam.ID, "client", fam.ClientOrigin)
	}
	return nil, bad
}

func (s *Server) family(id string) (Family, bool) {
	fams, err := s.cfg.Store.ListFamilies()
	if err != nil {
		return Family{}, false
	}
	for _, f := range fams {
		if f.ID == id {
			return f, true
		}
	}
	return Family{}, false
}

// ---- /revoke (RFC 7009) ----

// handleRevoke revokes the whole family of the presented access or refresh
// token. Unknown tokens still get 200, per the RFC. Holding the token is the
// authority (public client, no secret).
func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	p, e := s.readForm(w, r)
	if e != nil {
		tokenError(w, e)
		return
	}
	tok := p["token"]
	if tok == "" {
		tokenError(w, oerr("invalid_request", "token is required"))
		return
	}
	h := hashToken(tok)
	fid := ""
	if ref, ok, _ := s.cfg.Store.GetRefresh(h); ok {
		fid = ref.FamilyID
	} else if acc, ok, _ := s.cfg.Store.GetAccess(h); ok {
		fid = acc.FamilyID
	}
	if fid != "" {
		if _, err := s.cfg.Store.RevokeFamily(fid); err != nil {
			s.log.Error("oauth: revoke", "err", err)
			tokenError(w, errInternal)
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

// ---- resource-server and sessions API ----

// Verify checks an access token for the MCP layer (use it as the go-sdk
// auth.TokenVerifier's core). The audience must equal the configured resource.
func (s *Server) Verify(token string) (TokenInfo, error) {
	acc, ok, err := s.cfg.Store.GetAccess(hashToken(token))
	if err != nil || !ok {
		return TokenInfo{}, ErrInvalidToken
	}
	if !s.cfg.Now().Before(acc.Expires) || subtle.ConstantTimeCompare([]byte(acc.Audience), []byte(s.cfg.Resource)) != 1 {
		return TokenInfo{}, ErrInvalidToken
	}
	// Only scopes this server currently advertises count: a token granted
	// truenas:apps:update while app updates were on carries no write once
	// they are off (D27).
	var scopes []string
	for _, sc := range strings.Fields(acc.Scope) {
		if slices.Contains(s.cfg.Scopes, sc) {
			scopes = append(scopes, sc)
		}
	}
	return TokenInfo{Scopes: scopes, Expiration: acc.Expires, UserID: "owner",
		ClientID: acc.ClientID, FamilyID: acc.FamilyID, Audience: acc.Audience}, nil
}

// ListSessions lists active grants, newest first.
func (s *Server) ListSessions(_ context.Context) ([]SessionInfo, error) {
	fams, err := s.cfg.Store.ListFamilies()
	if err != nil {
		return nil, err
	}
	sort.Slice(fams, func(i, j int) bool { return fams[i].Created.After(fams[j].Created) })
	out := make([]SessionInfo, len(fams))
	for i, f := range fams {
		out[i] = SessionInfo{ID: f.ID, ClientOrigin: f.ClientOrigin, Scope: f.Scope,
			Created: f.Created, LastUsed: f.LastUsed, LastIP: f.LastIP}
	}
	return out, nil
}

// RevokeSession revokes one grant by family ID.
func (s *Server) RevokeSession(_ context.Context, id string) error {
	ok, err := s.cfg.Store.RevokeFamily(id)
	if err == nil && !ok {
		return fmt.Errorf("oauth: no such session")
	}
	return err
}

// RevokeAll revokes every grant (the backup CLI calls this) and returns how
// many were removed.
func (s *Server) RevokeAll(_ context.Context) (int, error) { return RevokeAll(s.cfg.Store) }
