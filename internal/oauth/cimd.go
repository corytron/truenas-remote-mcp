package oauth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	pathpkg "path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// CIMDConfig configures Client ID Metadata Document resolution (design §3.2).
type CIMDConfig struct {
	// Clients are the exact client_id URLs that may be used (design §3.2).
	// The one exception is claude.ai: any https://claude.ai/<path> is accepted,
	// but only with ClaudeHostedCallback (see claudeHostedClient, D26).
	Clients []AllowedClient
	// LookupNetIP overrides name resolution (tests only).
	LookupNetIP func(ctx context.Context, host string) ([]netip.Addr, error)
	// IPAllowed decides whether a resolved address may be dialled. Nil means
	// public addresses only (the production guard); tests may widen it.
	IPAllowed func(netip.Addr) bool
	// RootCAs overrides the trust roots (tests only).
	RootCAs *x509.CertPool
	// Timeout bounds one fetch; zero means 5 s.
	Timeout time.Duration
	// Now is replaceable in tests.
	Now func() time.Time
}

const (
	cimdMaxBody  = 64 << 10
	cimdMinCache = time.Minute
	cimdMaxCache = 24 * time.Hour
	cimdDefCache = time.Hour
)

// AllowedClient is one allowlisted client_id URL. When RedirectURIs is set,
// only those exact URIs (from the ones the document lists) are ever accepted,
// so a changed document cannot widen the redirect set.
type AllowedClient struct {
	ID           string
	RedirectURIs []string
}

// ClaudeHostedCallback is the one callback claude.ai's connector uses.
const ClaudeHostedCallback = "https://claude.ai/api/mcp/auth_callback"

// DefaultClients are the built-in exact allowlist entries (design §3.2).
// claude.ai connector client_ids are not listed: they are matched by host with
// the pinned callback (claudeHostedClient, D26).
func DefaultClients() []AllowedClient {
	return []AllowedClient{
		{ID: "https://claude.ai/oauth/claude-code-client-metadata", RedirectURIs: []string{"http://localhost/callback", "http://127.0.0.1/callback"}},
	}
}

// Client is a validated CIMD client.
type Client struct {
	ID           string
	Name         string // self-asserted: never shown as the identity
	Origin       string // host of the client_id URL: what the owner sees
	RedirectURIs []string
}

type cimdEntry struct {
	c       Client
	expires time.Time
}

type cimdResolver struct {
	cfg    CIMDConfig
	client *http.Client
	mu     sync.Mutex
	cache  map[string]cimdEntry
}

var (
	errClient     = errors.New("invalid client")
	errNotAllowed = fmt.Errorf("%w: client_id is not on the allowlist", errClient)
	errIPBlocked  = errors.New("cimd: address is not allowed")
	errMismatch   = fmt.Errorf("%w: document client_id does not equal its URL", errClient)
	errTooLarge   = fmt.Errorf("%w: metadata document over 64 KiB", errClient)
	errStatus     = fmt.Errorf("%w: metadata document status is not 200 (redirects are not followed)", errClient)
)

func newCIMDResolver(cfg CIMDConfig) *cimdResolver {
	if cfg.IPAllowed == nil {
		cfg.IPAllowed = isPublicIP
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	dialer := &net.Dialer{
		Timeout: cfg.Timeout,
		// Control runs for every connection attempt with the concrete
		// address, so it also defeats DNS rebinding between check and dial.
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !cfg.IPAllowed(ap.Addr().Unmap()) {
				return fmt.Errorf("%w: %s", errIPBlocked, address)
			}
			return nil
		},
	}
	tr := &http.Transport{
		Proxy: nil, // never via an environment proxy
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if ip, err := netip.ParseAddr(host); err == nil { // literal
				if !cfg.IPAllowed(ip.Unmap()) {
					return nil, fmt.Errorf("%w: %s", errIPBlocked, host)
				}
			} else {
				lookup := cfg.LookupNetIP
				if lookup == nil {
					lookup = func(ctx context.Context, h string) ([]netip.Addr, error) {
						return net.DefaultResolver.LookupNetIP(ctx, "ip", h)
					}
				}
				ips, err := lookup(ctx, host)
				if err != nil {
					return nil, err
				}
				for _, ip := range ips { // any private answer rejects the name
					if !cfg.IPAllowed(ip.Unmap()) {
						return nil, fmt.Errorf("%w: %s resolves to a disallowed address", errIPBlocked, host)
					}
				}
				// Dial the addresses just checked, not the name again, so a
				// second DNS answer cannot differ; Control re-checks anyway.
				var lastErr error = errors.New("cimd: no addresses")
				for _, ip := range ips {
					c, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
					if err == nil {
						return c, nil
					}
					lastErr = err
				}
				return nil, lastErr
			}
			return dialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.RootCAs},
		TLSHandshakeTimeout:    cfg.Timeout,
		ResponseHeaderTimeout:  cfg.Timeout,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 16 << 10,
	}
	return &cimdResolver{
		cfg: cfg, cache: map[string]cimdEntry{},
		client: &http.Client{
			Transport: tr, Timeout: cfg.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// claudeHostedClient reports whether id is https://claude.ai/<path>: host
// exactly claude.ai, no port, userinfo, query, fragment, percent-escapes,
// backslashes or control characters, and a normalised path (no "." or ".."
// segments, no empty segments). Such a client is only ever accepted with the
// pinned ClaudeHostedCallback, so its codes can only go back to claude.ai (D26).
func claudeHostedClient(id string) bool {
	const prefix = "https://claude.ai/"
	if !strings.HasPrefix(id, prefix) || len(id) == len(prefix) ||
		strings.ContainsFunc(id, func(r rune) bool {
			return r <= 0x20 || r == 0x7f || r == '%' || r == '\\' || r == '?' || r == '#' || r == '@'
		}) {
		return false
	}
	path := id[len(prefix)-1:]
	if path != pathpkg.Clean(path) && path != pathpkg.Clean(path)+"/" {
		return false
	}
	for _, seg := range strings.Split(path[1:], "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	u, err := url.Parse(id)
	return err == nil && u.Scheme == "https" && u.Host == "claude.ai" && u.User == nil && u.Port() == "" &&
		u.RawQuery == "" && u.Fragment == "" && u.EscapedPath() == path
}

// allowed finds the allowlist entry for id (exact match first, then the
// claude.ai host rule) and syntax-checks the URL.
func (r *cimdResolver) allowed(id string) (*url.URL, AllowedClient, error) {
	var ent AllowedClient
	found := false
	for _, c := range r.cfg.Clients {
		if c.ID == id { // exact, case-sensitive string comparison
			ent, found = c, true
			break
		}
	}
	if !found && claudeHostedClient(id) {
		ent, found = AllowedClient{ID: id, RedirectURIs: []string{ClaudeHostedCallback}}, true
	}
	if !found {
		return nil, ent, errNotAllowed
	}
	u, err := url.Parse(id)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" ||
		u.RawQuery != "" || u.Path == "" || u.Path == "/" || u.Port() != "" && u.Hostname() == "" {
		return nil, ent, fmt.Errorf("%w: client_id must be an https URL with a path", errClient)
	}
	return u, ent, nil
}

// Resolve returns the validated client for clientID, from cache or fetched.
func (r *cimdResolver) Resolve(ctx context.Context, clientID string) (Client, error) {
	u, ent, err := r.allowed(clientID)
	if err != nil {
		return Client{}, err
	}
	now := r.cfg.Now()
	r.mu.Lock()
	e, ok := r.cache[clientID]
	r.mu.Unlock()
	if ok && now.Before(e.expires) {
		return e.c, nil
	}
	ctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil)
	if err != nil {
		return Client{}, fmt.Errorf("%w: %v", errClient, err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return Client{}, fmt.Errorf("%w: fetching metadata document failed: %w", errClient, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK { // includes every redirect
		return Client{}, fmt.Errorf("%w: %d", errStatus, resp.StatusCode)
	}
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt != "application/json" {
		return Client{}, fmt.Errorf("%w: metadata document is not JSON", errClient)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, cimdMaxBody+1))
	if err != nil {
		return Client{}, fmt.Errorf("%w: metadata document unreadable", errClient)
	}
	if len(body) > cimdMaxBody {
		return Client{}, errTooLarge
	}
	var doc struct {
		ClientID     string   `json:"client_id"`
		ClientName   string   `json:"client_name"`
		RedirectURIs []string `json:"redirect_uris"`
		AuthMethod   string   `json:"token_endpoint_auth_method"`
		ClientSecret string   `json:"client_secret"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return Client{}, fmt.Errorf("%w: metadata document is not valid JSON", errClient)
	}
	if doc.ClientID != clientID {
		return Client{}, errMismatch
	}
	if doc.ClientName == "" || len(doc.RedirectURIs) == 0 || len(doc.RedirectURIs) > 16 ||
		doc.ClientSecret != "" || (doc.AuthMethod != "" && doc.AuthMethod != "none") {
		return Client{}, fmt.Errorf("%w: metadata document is not a public client", errClient)
	}
	for _, ru := range doc.RedirectURIs {
		if _, err := parseRedirectURI(ru); err != nil {
			return Client{}, fmt.Errorf("%w: bad redirect_uri in document", errClient)
		}
	}
	uris := doc.RedirectURIs
	if len(ent.RedirectURIs) > 0 { // pinned: the document can only narrow
		uris = nil
		for _, ru := range doc.RedirectURIs {
			if slices.Contains(ent.RedirectURIs, ru) {
				uris = append(uris, ru)
			}
		}
		if len(uris) == 0 {
			return Client{}, fmt.Errorf("%w: document lists none of the pinned redirect URIs", errClient)
		}
	}
	c := Client{ID: clientID, Name: doc.ClientName, Origin: u.Host, RedirectURIs: uris}
	if ttl := cacheTTL(resp.Header.Get("Cache-Control")); ttl > 0 {
		r.mu.Lock()
		if len(r.cache) > 256 {
			clear(r.cache)
		}
		r.cache[clientID] = cimdEntry{c: c, expires: now.Add(ttl)}
		r.mu.Unlock()
	}
	return c, nil
}

// cacheTTL maps Cache-Control to a bounded lifetime; 0 means do not cache.
func cacheTTL(cc string) time.Duration {
	ttl := cimdDefCache
	for _, d := range strings.Split(strings.ToLower(cc), ",") {
		d = strings.TrimSpace(d)
		switch {
		case d == "no-store" || d == "no-cache":
			return 0
		case strings.HasPrefix(d, "max-age="):
			if n, err := strconv.ParseInt(d[len("max-age="):], 10, 64); err == nil && n >= 0 {
				ttl = time.Duration(min(n, int64(cimdMaxCache/time.Second))) * time.Second
			}
		}
	}
	return max(ttl, cimdMinCache)
}

// parseRedirectURI accepts https URLs and http loopback URLs, no fragment.
func parseRedirectURI(s string) (*url.URL, error) {
	if len(s) > 2048 {
		return nil, errors.New("redirect_uri too long")
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Fragment != "" || u.User != nil || strings.Contains(s, "#") {
		return nil, errors.New("invalid redirect_uri")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return nil, errors.New("http redirect_uri must be loopback")
		}
	default:
		return nil, errors.New("invalid redirect_uri scheme")
	}
	return u, nil
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.IsLoopback()
}

// redirectMatches is an exact string match, except that for http loopback
// URIs the port is ignored (RFC 8252 section 7.3).
func redirectMatches(registered []string, got string) bool {
	gu, err := parseRedirectURI(got)
	if err != nil {
		return false
	}
	for _, reg := range registered {
		if reg == got {
			return true
		}
		ru, err := parseRedirectURI(reg)
		if err != nil || ru.Scheme != "http" || gu.Scheme != "http" {
			continue
		}
		if ru.Hostname() == gu.Hostname() && ru.EscapedPath() == gu.EscapedPath() && ru.RawQuery == gu.RawQuery {
			return true
		}
	}
	return false
}

var blockedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.88.99.0/24", "::/96", "64:ff9b:1::/48", "2001::/23", "3fff::/20", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "64:ff9b::/96", "100::/64",
		"2001:db8::/32", "2002::/16", "fc00::/7",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// isPublicIP reports whether ip is a globally routable unicast address.
func isPublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}
