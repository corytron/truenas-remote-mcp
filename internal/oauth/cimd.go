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
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// CIMDConfig configures Client ID Metadata Document resolution (design §3.2).
type CIMDConfig struct {
	// AllowedHosts are the exact URL hosts (host or host:port, lowercase) a
	// client_id may use, for example "claude.ai".
	AllowedHosts []string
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

var errClient = errors.New("invalid client")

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
				return fmt.Errorf("cimd: address %s is not allowed", address)
			}
			return nil
		},
	}
	tr := &http.Transport{
		Proxy: nil, // never via an environment proxy
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if ip, err := netip.ParseAddr(host); err == nil { // literal
				if !cfg.IPAllowed(ip.Unmap()) {
					return nil, fmt.Errorf("cimd: address %s is not allowed", host)
				}
			} else {
				ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
				if err != nil {
					return nil, err
				}
				for _, ip := range ips { // any private answer rejects the name
					if !cfg.IPAllowed(ip.Unmap()) {
						return nil, fmt.Errorf("cimd: %s resolves to a disallowed address", host)
					}
				}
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

// parseClientID checks the syntax and allowlist of a client_id URL.
func (r *cimdResolver) parseClientID(id string) (*url.URL, error) {
	if len(id) > 512 {
		return nil, fmt.Errorf("%w: client_id too long", errClient)
	}
	u, err := url.Parse(id)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
		u.Fragment != "" || u.RawQuery != "" || u.Path == "" || u.Path == "/" ||
		strings.Contains(u.Path, "/./") || strings.Contains(u.Path, "/../") {
		return nil, fmt.Errorf("%w: client_id must be an https URL with a path", errClient)
	}
	if !slices.Contains(r.cfg.AllowedHosts, strings.ToLower(u.Host)) {
		return nil, fmt.Errorf("%w: client_id host is not allowed", errClient)
	}
	return u, nil
}

// Resolve returns the validated client for clientID, from cache or fetched.
func (r *cimdResolver) Resolve(ctx context.Context, clientID string) (Client, error) {
	u, err := r.parseClientID(clientID)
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
		return Client{}, fmt.Errorf("%w: fetching metadata document failed", errClient)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK { // includes every redirect
		return Client{}, fmt.Errorf("%w: metadata document status %d", errClient, resp.StatusCode)
	}
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt != "application/json" {
		return Client{}, fmt.Errorf("%w: metadata document is not JSON", errClient)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, cimdMaxBody+1))
	if err != nil || len(body) > cimdMaxBody {
		return Client{}, fmt.Errorf("%w: metadata document unreadable or over 64 KiB", errClient)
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
		return Client{}, fmt.Errorf("%w: document client_id does not equal its URL", errClient)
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
	c := Client{ID: clientID, Name: doc.ClientName, Origin: u.Host, RedirectURIs: doc.RedirectURIs}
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
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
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
