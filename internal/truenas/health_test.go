package truenas_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/truenas"
	"github.com/corytron/truenas-remote-mcp/test/fake"
)

func TestHealthReads(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	s.SetRoles(fake.RoleAlertListRead, fake.RoleAppsRead, "POOL_READ", "DISK_READ", "REPORTING_READ",
		"SNAPSHOT_TASK_READ", "SYSTEM_UPDATE_READ", "SYSTEM_GENERAL_READ", "CERTIFICATE_READ")
	c := start(t, s, nil)
	waitSync(t, c)
	ctx := context.Background()

	pools, err := c.Pools(ctx)
	if err != nil || len(pools) != 1 || pools[0].Name != "tank" || !pools[0].Fragmentation.Set || pools[0].Fragmentation.V != 3 {
		t.Fatalf("Pools = %+v, %v", pools, err)
	}
	if sc, err := c.PoolScrubs(ctx); err != nil || sc[0].Schedule.String() != "00 00 * * 7" {
		t.Fatalf("PoolScrubs = %+v, %v", sc, err)
	}
	if d, err := c.Disks(ctx); err != nil || d[0].Name != "sda" || d[0].Pool == nil || *d[0].Pool != "tank" {
		t.Fatalf("Disks = %+v, %v", d, err)
	}
	if tm, err := c.DiskTemperatures(ctx); err != nil || tm["sda"] == nil || *tm["sda"] != 31 {
		t.Fatalf("DiskTemperatures = %+v, %v", tm, err)
	}
	if _, err := c.SnapshotTasks(ctx); err != nil {
		t.Fatal(err)
	}
	if u, err := c.UpdateStatus(ctx); err != nil || u.Code != "NORMAL" {
		t.Fatalf("UpdateStatus = %+v, %v", u, err)
	}
	if u, err := c.UpdateConfig(ctx); err != nil || !u.Autocheck {
		t.Fatalf("UpdateConfig = %+v, %v", u, err)
	}
	if _, err := c.RebootInfo(ctx); err != nil {
		t.Fatal(err)
	}
	if v, err := c.Version(ctx); err != nil || v != "TrueNAS-25.10.8" {
		t.Fatalf("Version = %q, %v", v, err)
	}
	if cs, err := c.Certificates(ctx); err != nil || len(cs) != 1 {
		t.Fatalf("Certificates = %+v, %v", cs, err)
	}
}

func TestHealthReadWithoutRole(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	c := start(t, s, nil) // default roles: alerts and apps only
	waitSync(t, c)
	_, err := c.Pools(context.Background())
	var na *truenas.NotAuthorizedError
	if !errors.Is(err, truenas.ErrNotAuthorized) || !errors.As(err, &na) || na.Method != "pool.query" {
		t.Fatalf("Pools without role = %v", err)
	}
	// A method with no role still works.
	if _, err := c.Version(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// app.query without APPS_READ is a NotAuthorizedError too, so list_apps can
// answer missing_role (review of #67).
func TestAppsWithoutRole(t *testing.T) {
	s := fake.New(fake.Options{Roles: []string{"ALERT_LIST_READ"}})
	defer s.Close()
	c := start(t, s, nil)
	waitSync(t, c)
	_, err := c.Apps(context.Background())
	var na *truenas.NotAuthorizedError
	if !errors.As(err, &na) || na.Method != "app.query" {
		t.Fatalf("Apps without role = %v", err)
	}
}

func TestAppStats(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	c := start(t, s, nil)
	var mu sync.Mutex
	var idle func()
	c.SetStatsClock(func(d time.Duration, f func()) func() bool {
		mu.Lock()
		defer mu.Unlock()
		if d != 5*time.Minute {
			t.Errorf("idle = %v", d)
		}
		idle = f
		return func() bool { return true }
	})
	waitSync(t, c)
	got, err := c.AppStats(context.Background())
	if err != nil || len(got) != 2 || got[0].Name != "nextcloud" || got[0].NetRxPerSec != 1024 || got[0].MemoryBytes != 536870912 || got[0].BlkioWrite != 8192 {
		t.Fatalf("AppStats = %+v, %v", got, err)
	}
	// Warm (D34): the subscription stays open and the next call answers at
	// once from the sample it holds.
	start := time.Now()
	if got, err = c.AppStats(context.Background()); err != nil || len(got) != 2 || time.Since(start) > 40*time.Millisecond {
		t.Fatalf("warm AppStats = %+v, %v after %v", got, err, time.Since(start))
	}
	if s.Unsubscribes() != 0 {
		t.Errorf("unsubscribes while warm = %d", s.Unsubscribes())
	}
	// 5 min after the last call the idle timer closes it.
	mu.Lock()
	f := idle
	mu.Unlock()
	f()
	for i := 0; i < 50 && s.Unsubscribes() == 0; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if s.Unsubscribes() != 1 {
		t.Errorf("unsubscribes = %d", s.Unsubscribes())
	}
	// The next call is cold again and waits for a first event.
	start = time.Now()
	if got, err = c.AppStats(context.Background()); err != nil || len(got) != 2 || time.Since(start) < 30*time.Millisecond {
		t.Fatalf("cold AppStats = %+v, %v after %v", got, err, time.Since(start))
	}
	// The alert subscription still works.
	s.AddAlert("TestKlass", "WARNING", "after stats")
	for i := 0; i < 100; i++ {
		if al, _, _ := c.Snapshot(); len(al) == 1 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("alert event not applied after app.stats")
}

// A link drop ends the warm subscription; the next call starts a new one.
func TestAppStatsWarmEndsOnDrop(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	c := start(t, s, nil)
	waitSync(t, c)
	if _, err := c.AppStats(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.DropConnections()
	var err error
	for i := 0; i < 100; i++ {
		time.Sleep(30 * time.Millisecond)
		if _, err = c.AppStats(context.Background()); err == nil {
			return
		}
	}
	t.Fatalf("AppStats after reconnect: %v", err)
}

func TestAppStatsWithoutRole(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	c := start(t, s, nil)
	waitSync(t, c)
	s.SetRoles(fake.RoleAlertListRead)
	_, err := c.AppStats(context.Background())
	var na *truenas.NotAuthorizedError
	if !errors.As(err, &na) || na.Method != "app.stats" {
		t.Fatalf("AppStats without role = %v", err)
	}
}
