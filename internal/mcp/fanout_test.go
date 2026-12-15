package mcp

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestForEachLimit(t *testing.T) {
	var running, peak, done atomic.Int32
	forEachLimit(20, 4, func(int) {
		n := running.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(2 * time.Millisecond)
		running.Add(-1)
		done.Add(1)
	})
	if done.Load() != 20 {
		t.Fatalf("ran %d of 20", done.Load())
	}
	if p := peak.Load(); p > 4 || p < 2 {
		t.Fatalf("peak %d, want 2..%d", p, 4)
	}
	out := make([]int, 5)
	forEachLimit(5, 0, func(i int) { out[i] = i * i })
	if out[4] != 16 {
		t.Fatalf("results by index: %v", out)
	}
	forEachLimit(0, 4, func(int) { t.Fatal("ran with n = 0") })
}

func TestForEachLimitCarriesPanic(t *testing.T) {
	defer func() {
		if p := recover(); p != "boom" {
			t.Fatalf("recovered %v, want boom", p)
		}
	}()
	forEachLimit(3, 2, func(i int) {
		if i == 1 {
			panic("boom")
		}
	})
	t.Fatal("no panic reached the caller")
}
