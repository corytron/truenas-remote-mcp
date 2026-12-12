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
	now         func() time.Time
	mu          sync.Mutex
	buckets     map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

const maxBuckets = 10000

// NewRateLimiter allows burst requests, refilled at perSecond. trustedHeader
// (for example "Cf-Connecting-Ip"), when non-empty, names a header set by a
// trusted proxy that the edge guarantees to overwrite; otherwise only the TCP
// peer address is used. Never configure a header the client can send directly.
func NewRateLimiter(perSecond float64, burst int, trustedHeader string) *RateLimiter {
	return &RateLimiter{
		rate: perSecond, burst: float64(burst), header: trustedHeader,
		now: time.Now, buckets: map[string]*bucket{},
	}
}

// ClientIP returns the request's client address per the trusted-header rule.
func (l *RateLimiter) ClientIP(r *http.Request) string {
	return clientIP(r, l.header)
}

func clientIP(r *http.Request, header string) string {
	if header != "" {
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

// Allow takes one token for key, reporting whether one was available.
func (l *RateLimiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= maxBuckets {
			for k, v := range l.buckets { // drop idle entries, then any
				if now.Sub(v.last) > time.Minute || len(l.buckets) >= maxBuckets {
					delete(l.buckets, k)
					if len(l.buckets) < maxBuckets*9/10 {
						break
					}
				}
			}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens = min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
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
		if !l.Allow(l.ClientIP(r)) {
			w.Header().Set("Retry-After", "5")
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}
