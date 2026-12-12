package truenas

import (
	"testing"
	"time"
)

func TestBackoffWaitBounds(t *testing.T) {
	cases := []struct {
		delay, max time.Duration
		frac       float64
		want       time.Duration
	}{
		{time.Second, 5 * time.Minute, 0, 500 * time.Millisecond},
		{time.Second, 5 * time.Minute, 1, time.Second},
		{time.Second, 5 * time.Minute, 0.5, 750 * time.Millisecond},
		{10 * time.Minute, 5 * time.Minute, 1, 5 * time.Minute}, // misconfig: capped
		{10 * time.Minute, 5 * time.Minute, 0, 150 * time.Second},
		{time.Second, 5 * time.Minute, -3, 500 * time.Millisecond},
		{time.Second, 5 * time.Minute, 9, time.Second},
	}
	for _, c := range cases {
		if got := backoffWait(c.delay, c.max, c.frac); got != c.want {
			t.Errorf("backoffWait(%v,%v,%v)=%v want %v", c.delay, c.max, c.frac, got, c.want)
		}
	}
}

func TestNextDelayCapsAtMax(t *testing.T) {
	d := time.Second
	var seq []time.Duration
	for range 12 {
		d = nextDelay(d, 5*time.Minute)
		seq = append(seq, d)
	}
	if seq[0] != 2*time.Second || seq[len(seq)-1] != 5*time.Minute {
		t.Fatalf("sequence %v", seq)
	}
	for _, v := range seq {
		if v > 5*time.Minute {
			t.Fatalf("exceeds cap: %v", v)
		}
	}
}

func TestConfigRedactsAPIKey(t *testing.T) {
	cfg := Config{URL: "wss://192.0.2.8/api/current", Username: "u", APIKey: "sekrit-key"}
	for _, s := range []string{cfg.String(), cfg.GoString(), cfg.LogValue().String()} {
		if contains(s, "sekrit-key") {
			t.Fatalf("leaked: %s", s)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
