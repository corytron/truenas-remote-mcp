package oauth

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// RateLimiter is a per-client-IP token bucket for the owner paths (§2).
type RateLimiter struct {
	rate, burst float64 // tokens per second, bucket size
	header      string
	proxies     []netip.Prefix
	now         func() time.Time
	mu          sync.Mutex
	buckets     map[string]*bucket
	lastSweep   time.Time
	overflows   int // overflow buckets in the map
}

type bucket struct {
	tokens float64
	last   time.Time
}

const maxBuckets = 10000

// While the map is full, new keys share an overflow bucket per coarse
// network (IPv4 /24, IPv6 /48), so an attacker who fills the map drains only
// its own networks' overflow, not the owner's (#45). At most maxOverflow such
// buckets exist; past that, everything left shares one.
const (
	overflowPrefix = "\x00of:"
	maxOverflow    = 1000
)

// overflowKey maps a limit key to its coarse network's overflow bucket.
func overflowKey(key string, n int) string {
	if n >= maxOverflow {
		return overflowPrefix + "all"
	}
	if a, err := netip.ParseAddr(key); err == nil && a.Is4() {
		p, _ := a.Prefix(24)
		return overflowPrefix + p.String()
	}
	if p, err := netip.ParsePrefix(key); err == nil {
		q, _ := p.Addr().Prefix(48)
		return overflowPrefix + q.String()
	}
	return overflowPrefix + "all"
}

// NewRateLimiter allows burst requests, refilled at perSecond. trustedHeader
// (for example "Cf-Connecting-Ip"), when non-empty, names a header set by a
// trusted proxy, honoured only when the TCP peer is inside trustedProxies;
// otherwise only the peer address is used. IPv6 clients share one bucket per /64.
func NewRateLimiter(perSecond float64, burst int, trustedHeader string, trustedProxies []netip.Prefix) *RateLimiter {
	return &RateLimiter{
		rate: perSecond, burst: float64(burst), header: trustedHeader, proxies: trustedProxies,
		now: time.Now, buckets: map[string]*bucket{},
	}
}

// ClientIP returns the request's client address per the trusted-header rule.
func (l *RateLimiter) ClientIP(r *http.Request) string {
	return clientIP(r, l.header, l.proxies)
}

func clientIP(r *http.Request, header string, proxies []netip.Prefix) string {
	if header != "" && peerTrusted(r, proxies) {
		if v := r.Header.Get(header); v != "" {
			// Use the last entry: the one appended by the nearest proxy.
			parts := strings.Split(v, ",")
			if ip, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1])); err == nil {
				return ip.Unmap().String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func peerTrusted(r *http.Request, proxies []netip.Prefix) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	for _, p := range proxies {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// limitKey buckets IPv6 addresses by /64.
func limitKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Is4() {
		return ip
	}
	p, _ := a.Prefix(64)
	return p.String()
}

// Allow takes one token for key, reporting whether one was available.
func (l *RateLimiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= maxBuckets && now.Sub(l.lastSweep) >= time.Second {
			// Drop only buckets that have refilled completely: forgetting one
			// is the same as keeping it, so eviction gives no one extra
			// tokens (#45). The sweep runs at most once a second.
			l.lastSweep = now
			for k, v := range l.buckets {
				if v.tokens+max(0, now.Sub(v.last).Seconds())*l.rate >= l.burst {
					if strings.HasPrefix(k, overflowPrefix) {
						l.overflows--
					}
					delete(l.buckets, k)
				}
			}
		}
		if len(l.buckets) >= maxBuckets {
			// Still full: new addresses share their network's overflow
			// bucket until entries refill and are swept.
			key = overflowKey(key, l.overflows)
			b = l.buckets[key]
			if b == nil {
				l.overflows++
			}
		}
		if b == nil {
			b = &bucket{tokens: l.burst, last: now}
			l.buckets[key] = b
		}
	}
	b.tokens = min(l.burst, b.tokens+max(0, now.Sub(b.last).Seconds())*l.rate) // a clock step back adds nothing
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Middleware rejects over-limit requests with 429.
func (l *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !l.Allow(limitKey(l.ClientIP(r))) {
			w.Header().Set("Retry-After", "5")
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}
