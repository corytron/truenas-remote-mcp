package truenas_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/truenas"
	"github.com/corytron/truenas-remote-mcp/test/fake"
)

func logRig(t *testing.T) (*fake.Server, *truenas.Client) {
	t.Helper()
	s := fake.New(fake.Options{})
	t.Cleanup(s.Close)
	s.SeedLogApps()
	c := start(t, s, nil)
	waitSync(t, c)
	return s, c
}

func TestAppLogsCollectsAndUnsubscribes(t *testing.T) {
	s, c := logRig(t)
	evs, err := c.AppLogsAll(context.Background(), "jellyfin", "c-jf", 100, 300*time.Millisecond, 5*time.Second)
	if err != nil || len(evs) != len(fake.DefaultLogLines) {
		t.Fatalf("got %d lines, err %v", len(evs), err)
	}
	if evs[1].Data != fake.DefaultLogLines[1] || evs[0].Timestamp == nil {
		t.Fatalf("line 1: %+v", evs[1])
	}
	eventually(t, "unsubscribe", func() bool { return s.LogSubscriptions() == 0 })
	// The alert subscription still works.
	s.AddAlert("Test", "WARNING", "after logs")
	eventually(t, "alert", func() bool { return len(ids(c)) == 1 })
}

func TestAppLogsStopsAtLinesAndTail(t *testing.T) {
	s, c := logRig(t)
	evs, err := c.AppLogsAll(context.Background(), "jellyfin", "c-jf", 2, time.Second, 5*time.Second)
	if err != nil || len(evs) != 2 || evs[1].Data != fake.DefaultLogLines[len(fake.DefaultLogLines)-1] {
		t.Fatalf("got %+v, err %v", evs, err)
	}
	if tails := s.LogSubscribes(); len(tails) != 1 || tails[0] != 2 {
		t.Fatalf("tail_lines sent: %v", tails)
	}
}

func TestAppLogsTotalLimit(t *testing.T) {
	s, c := logRig(t)
	s.SetLogs("c-jf") // no lines: nothing arrives
	start := time.Now()
	evs, err := c.AppLogsAll(context.Background(), "jellyfin", "c-jf", 10, time.Hour, 200*time.Millisecond)
	if err != nil || len(evs) != 0 || time.Since(start) > 3*time.Second {
		t.Fatalf("got %d lines, err %v, after %v", len(evs), err, time.Since(start))
	}
}

func TestAppLogsStoppedAppSurfacesError(t *testing.T) {
	_, c := logRig(t)
	_, err := c.AppLogsAll(context.Background(), "adguard", "x", 10, time.Second, 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "App is not running") {
		t.Fatalf("err = %v", err)
	}
}

func TestSubscribeRefusesOtherSources(t *testing.T) {
	_, c := logRig(t)
	for _, n := range []string{"alert.list", "app.upgrade", "app.config:{}"} {
		if _, err := c.Subscribe(context.Background(), n); !errors.Is(err, truenas.ErrSourceRefused) {
			t.Errorf("Subscribe(%q) = %v", n, err)
		}
	}
}

func TestAppLogsWithoutRole(t *testing.T) {
	s, c := logRig(t)
	s.SetRoles(fake.RoleAlertListRead)
	if _, err := c.AppLogsAll(context.Background(), "jellyfin", "c-jf", 5, time.Second, 2*time.Second); err == nil {
		t.Fatal("no error without APPS_READ")
	}
}
