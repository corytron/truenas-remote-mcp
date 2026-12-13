package oauth

import (
	"fmt"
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

// TestRateLimitOwnerNotLockedOut: an attacker who fills the map from one
// IPv6 /48 and drains that network's overflow cannot starve the owner, who
// comes from another network and gets an overflow bucket of their own (#45).
func TestRateLimitOwnerNotLockedOut(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := NewRateLimiter(1, 3, "", nil)
	l.now = func() time.Time { return now }
	for i := 0; len(l.buckets) < maxBuckets; i++ {
		k := limitKey(fmt.Sprintf("2001:db8:1:%x::1", i))
		for j := 0; j < 3; j++ {
			l.Allow(k)
		}
	}
	now = now.Add(1100 * time.Millisecond)
	for i := 0; i < 50; i++ { // new attacker /64s drain the attacker /48's overflow
		l.Allow(limitKey(fmt.Sprintf("2001:db8:1:%x::1", 0xf000+i)))
	}
	if l.Allow(limitKey("2001:db8:1:ffff:1::1")) {
		t.Fatal("attacker network's overflow not drained")
	}
	if !l.Allow(limitKey("203.0.113.7")) {
		t.Fatal("owner from another network refused while the map is full")
	}
}

// TestRateLimitSweepOncePerSecond: a full map is swept at most once a second.
func TestRateLimitSweepOncePerSecond(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := NewRateLimiter(1, 3, "", nil)
	l.now = func() time.Time { return now }
	for i := 0; len(l.buckets) < maxBuckets; i++ {
		k := "k" + strconv.Itoa(i)
		for j := 0; j < 3; j++ {
			l.Allow(k)
		}
	}
	now = now.Add(1100 * time.Millisecond)
	l.Allow("first") // sweeps: nothing has refilled, so nothing is dropped
	n := len(l.buckets)
	now = now.Add(500 * time.Millisecond).Add(10 * time.Second) // all refilled, but...
	l.lastSweep = now.Add(-500 * time.Millisecond)              // ...the last sweep was 0.5 s ago
	l.Allow("second")
	if len(l.buckets) < n {
		t.Fatalf("swept again within a second: %d -> %d", n, len(l.buckets))
	}
	now = now.Add(time.Second)
	l.Allow("third")
	if len(l.buckets) >= n {
		t.Fatalf("no sweep after a second: %d buckets", len(l.buckets))
	}
}

// TestRateLimitClockStepBack: a clock step backwards neither adds nor removes tokens.
func TestRateLimitClockStepBack(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := NewRateLimiter(1, 3, "", nil)
	l.now = func() time.Time { return now }
	l.Allow("a")
	now = now.Add(-time.Hour)
	got := 0
	for i := 0; i < 5; i++ {
		if l.Allow("a") {
			got++
		}
	}
	if got != 2 { // 3 - 1 already used, nothing added by the step back
		t.Fatalf("clock step back: %d allowed, want 2", got)
	}
}
