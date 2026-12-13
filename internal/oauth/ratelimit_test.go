package oauth

import (
	"strconv"
	"testing"
	"time"
)

// TestRateLimitEvictionNoReset is #45: forcing evictions with many addresses
// must not refill a throttled key, and a full map sends new keys to one
// shared overflow bucket until entries refill.
func TestRateLimitEvictionNoReset(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := NewRateLimiter(1, 3, "", nil)
	l.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		l.Allow("attacker")
	}
	if l.Allow("attacker") {
		t.Fatal("attacker not throttled")
	}
	for i := 0; len(l.buckets) < maxBuckets; i++ {
		for j := 0; j < 3; j++ { // exhaust each sprayed key, as an attacker would
			l.Allow("spray-" + strconv.Itoa(i))
		}
	}
	now = now.Add(1100 * time.Millisecond) // a sweep is due; nothing has refilled (about 1 token of 3)
	allowed := 0
	for i := 0; i < 1000; i++ {
		if l.Allow("fresh-" + strconv.Itoa(i)) {
			allowed++
		}
	}
	if allowed > 3 {
		t.Fatalf("full map: %d fresh keys allowed, want at most the overflow burst of 3", allowed)
	}
	if _, ok := l.buckets["attacker"]; !ok {
		t.Fatal("throttled attacker bucket was evicted")
	}
	if n := len(l.buckets); n > maxBuckets+1 { // the cap plus the overflow bucket
		t.Fatalf("map grew past the cap: %d", n)
	}
	now = now.Add(10 * time.Second) // everything has refilled: the next sweep may drop it all
	if !l.Allow("fresh-after") {
		t.Fatal("new key refused after buckets refilled")
	}
	if len(l.buckets) > maxBuckets/2 {
		t.Fatalf("sweep left %d refilled buckets", len(l.buckets))
	}
}

func BenchmarkRateLimitFullMapInsert(b *testing.B) {
	now := time.Unix(1_800_000_000, 0)
	l := NewRateLimiter(1, 3, "", nil)
	l.now = func() time.Time { return now }
	for i := 0; len(l.buckets) < maxBuckets; i++ {
		l.Allow("k" + strconv.Itoa(i))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		l.Allow("n" + strconv.Itoa(i))
	}
}
