package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/changes"
	"github.com/corytron/truenas-remote-mcp/internal/truenas"
)

// stubHealth holds the health reads; err maps a method to its failure.
type stubHealth struct {
	pools   []truenas.Pool
	scrubs  []truenas.PoolScrub
	disks   []truenas.Disk
	temps   map[string]*float64
	tasks   []truenas.SnapshotTask
	us      truenas.UpdateStatus
	uc      truenas.UpdateConfig
	ri      truenas.RebootInfo
	version string
	certs   []truenas.Certificate
	err     map[string]error
	stats   []truenas.AppStat
	vms     []truenas.VM
	vmMem   int64
	vmLog   []byte
	vmCut   bool
	tz      string
	jobs    []truenas.JobInfo
	report  truenas.Report
}

func (s *stubSource) Pools(context.Context) ([]truenas.Pool, error) {
	return s.health.pools, s.health.err["pool.query"]
}
func (s *stubSource) PoolScrubs(context.Context) ([]truenas.PoolScrub, error) {
	return s.health.scrubs, s.health.err["pool.scrub.query"]
}
func (s *stubSource) Disks(context.Context) ([]truenas.Disk, error) {
	return s.health.disks, s.health.err["disk.query"]
}
func (s *stubSource) DiskTemperatures(context.Context) (map[string]*float64, error) {
	return s.health.temps, s.health.err["disk.temperatures"]
}
func (s *stubSource) SnapshotTasks(context.Context) ([]truenas.SnapshotTask, error) {
	return s.health.tasks, s.health.err["pool.snapshottask.query"]
}
func (s *stubSource) UpdateStatus(context.Context) (truenas.UpdateStatus, error) {
	return s.health.us, s.health.err["update.status"]
}
func (s *stubSource) UpdateConfig(context.Context) (truenas.UpdateConfig, error) {
	return s.health.uc, s.health.err["update.config"]
}
func (s *stubSource) RebootInfo(context.Context) (truenas.RebootInfo, error) {
	return s.health.ri, s.health.err["system.reboot.info"]
}
func (s *stubSource) Version(context.Context) (string, error) {
	return s.health.version, s.health.err["system.version"]
}
func (s *stubSource) Certificates(context.Context) ([]truenas.Certificate, error) {
	return s.health.certs, s.health.err["certificate.query"]
}

func (s *stubSource) AppStats(context.Context) ([]truenas.AppStat, error) {
	return s.health.stats, s.health.err["app.stats"]
}

func (s *stubSource) VMs(context.Context) ([]truenas.VM, error) {
	return s.health.vms, s.health.err["vm.query"]
}
func (s *stubSource) AvailableVMMemory(context.Context) (int64, error) {
	return s.health.vmMem, s.health.err["vm.get_available_memory"]
}
func (s *stubSource) VMLog(context.Context, int64) ([]byte, bool, error) {
	return s.health.vmLog, s.health.vmCut, s.health.err["core.download"]
}
func (s *stubSource) Timezone(context.Context) (string, error) {
	return s.health.tz, s.health.err["system.general.config"]
}
func (s *stubSource) Jobs(context.Context, int) ([]truenas.JobInfo, error) {
	return s.health.jobs, s.health.err["core.get_jobs"]
}
func (s *stubSource) Report(context.Context, int) (truenas.Report, error) {
	return s.health.report, s.health.err["reporting.netdata_get_data"]
}

func strp(s string) *string  { return &s }
func f64(f float64) *float64 { return &f }

func leaf(name string, disk *string, status string, r, w, c int64) truenas.VDev {
	return truenas.VDev{Name: name, Status: status, Disk: disk, Stats: &truenas.Stats{ReadErrors: r, WriteErrors: w, ChecksumErrors: c}}
}

func TestConvPool(t *testing.T) {
	p := truenas.Pool{Name: "tank", Status: "DEGRADED", StatusCode: "CORRUPT_LABEL", Size: 3000, Allocated: 1000, Free: 2000,
		Fragmentation: truenas.FlexFloat{V: 12, Set: true},
		Topology: map[string][]truenas.VDev{
			"data": {{Name: "mirror-0", Status: "DEGRADED", Children: []truenas.VDev{
				leaf("g1", strp("sda"), "ONLINE", 1, 2, 3),
				leaf("1234567890", nil, "UNAVAIL", 10, 0, 0)}}},
			"log":   {leaf("g3", strp("sdc"), "ONLINE", 0, 0, 4)},
			"spare": {{Name: "g4", Status: "AVAIL"}}, // no stats
		}}
	got := convPool(p, map[string]truenas.PoolScrub{"tank": {PoolName: "tank", Enabled: true, Threshold: 35,
		Schedule: truenas.Cron{Minute: "00", Hour: "00", Dom: "*", Month: "*", Dow: "7"}}})
	if got.UsedPercent != 33.3 {
		t.Errorf("used_percent = %v", got.UsedPercent)
	}
	if got.Errors != (DeviceErrors{Read: 11, Write: 2, Checksum: 7}) {
		t.Errorf("errors = %+v", got.Errors)
	}
	// The AVAIL spare (g4) is healthy and not listed.
	want := []UnhealthyDevice{{"1234567890", "UNAVAIL"}}
	if len(got.UnhealthyDevices) != 1 || got.UnhealthyDevices[0] != want[0] {
		t.Errorf("unhealthy = %+v", got.UnhealthyDevices)
	}
	if got.ScrubSchedule == nil || got.ScrubSchedule.Schedule != "00 00 * * 7" || got.Scrub != nil {
		t.Errorf("schedule/scan = %+v / %+v", got.ScrubSchedule, got.Scrub)
	}
	if got.FragmentationPct == nil || *got.FragmentationPct != 12 {
		t.Errorf("frag = %v", got.FragmentationPct)
	}
	// A disk name beats the leaf name for a present device.
	p.Topology = map[string][]truenas.VDev{"data": {leaf("guid", strp("sdb"), "FAULTED", 0, 0, 0)}}
	if u := convPool(p, nil).UnhealthyDevices; len(u) != 1 || u[0].Name != "sdb" {
		t.Errorf("disk name: %+v", u)
	}
	// Zero size does not divide by zero.
	if convPool(truenas.Pool{}, nil).UsedPercent != 0 {
		t.Error("zero size")
	}
}

func TestConvTaskState(t *testing.T) {
	if got := convTask(truenas.SnapshotTask{ID: 1}); got.State != "UNKNOWN" || got.LastRun != "" {
		t.Errorf("no state: %+v", got)
	}
	got := convTask(truenas.SnapshotTask{ID: 2, Dataset: "tank/data", LifetimeValue: 2, LifetimeUnit: "WEEK",
		Schedule: truenas.Cron{Minute: "0", Hour: "*", Dom: "*", Month: "*", Dow: "*"},
		State:    &truenas.SnapshotTaskState{State: "ERROR", Datetime: truenas.Date{Time: time.UnixMilli(1797138003000).UTC()}, Error: "busy <b>x</b>"}})
	if got.Schedule != "0 * * * *" || got.State != "ERROR" || got.LastRun != "2026-12-13T05:00:03Z" || got.Error != "busy x" || got.Retention != (Retention{2, "WEEK"}) {
		t.Errorf("task = %+v", got)
	}
}

func TestParseCertTimeAndDaysLeft(t *testing.T) {
	now := time.Date(2027, 1, 10, 13, 7, 45, 0, time.UTC)
	c := convCert(truenas.Certificate{Name: "default", Until: "Tue Jan 19 13:07:45 2027"}, now)
	if c.Expires != "2027-01-19T13:07:45Z" || c.DaysLeft == nil || *c.DaysLeft != 9 {
		t.Errorf("cert = %+v", c)
	}
	// Single-digit day is space padded in the C locale.
	if c := convCert(truenas.Certificate{Until: "Sun Feb  7 00:00:00 2027"}, now); c.Expires != "2027-02-07T00:00:00Z" {
		t.Errorf("padded day: %+v", c)
	}
	// Expired: days_left is negative, floor.
	if c := convCert(truenas.Certificate{Until: "Tue Jan  5 13:07:45 2027", Expired: true}, now); c.DaysLeft == nil || *c.DaysLeft != -5 || !c.Expired {
		t.Errorf("expired: %+v", c)
	}
	if c := convCert(truenas.Certificate{Until: "junk"}, now); c.Expires != "" || c.DaysLeft != nil {
		t.Errorf("junk: %+v", c)
	}
}

func TestConvSystem(t *testing.T) {
	var us truenas.UpdateStatus
	_ = jsonUnmarshal(`{"code":"NORMAL","status":{"current_version":{"train":"TrueNAS-SCALE-Goldeye"},"new_version":{"version":"25.10.9"}},"error":null}`, &us)
	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	out := convSystem("TrueNAS-25.10.8", us, truenas.UpdateConfig{Autocheck: true},
		truenas.RebootInfo{Reasons: []truenas.RebootReason{{Code: "FIRMWARE", Reason: "new firmware"}}},
		[]truenas.Certificate{{Name: "b", Until: "Tue Jan 19 13:07:45 2027"}, {Name: "a", Until: "Tue Jan 19 13:07:45 2026"}}, now)
	if !out.Update.Available || out.Update.NewVersion != "25.10.9" || out.Update.Train != "TrueNAS-SCALE-Goldeye" || !out.Update.AutoCheck {
		t.Errorf("update = %+v", out.Update)
	}
	if !out.RebootRequired || out.Count != 2 || out.Certificates[0].Name != "a" {
		t.Errorf("out = %+v", out)
	}
	_ = jsonUnmarshal(`{"code":"ERROR","status":null,"error":{"reason":"no route"}}`, &us)
	if u := convSystem("v", us, truenas.UpdateConfig{}, truenas.RebootInfo{}, nil, now).Update; u.Available || u.Error != "no route" || u.Status != "ERROR" {
		t.Errorf("error update = %+v", u)
	}
}

func TestHealthErrMissingRole(t *testing.T) {
	tl := &tools{log: discard()}
	err := tl.healthErr("get_pools", &truenas.NotAuthorizedError{Method: "pool.scrub.query"})
	var te *toolError
	if !errors.As(err, &te) || te.Code != CodeMissingRole ||
		te.Message != "TrueNAS refused pool.scrub.query: add the POOL_READ role to the service account's privilege" {
		t.Errorf("err = %v", err)
	}
	if err := tl.healthErr("get_pools", errors.New("boom secret")); !strings.Contains(err.Error(), CodeNASError) || strings.Contains(err.Error(), "secret") {
		t.Errorf("nas error = %v", err)
	}
}

func jsonUnmarshal(s string, v any) error { return json.Unmarshal([]byte(s), v) }
func discard() *slog.Logger               { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func healthSource() *stubSource {
	var us truenas.UpdateStatus
	_ = jsonUnmarshal(`{"code":"NORMAL","status":{"current_version":{"train":"TrueNAS-SCALE-Goldeye"},"new_version":{"version":"25.10.9"}},"error":null}`, &us)
	return &stubSource{st: live(),
		apps: []truenas.App{
			{Name: "nextcloud", State: "RUNNING", Version: "1.2.3", HumanVersion: "29.0.1_1.2.3", UpgradeAvailable: true},
			{Name: "adguard", State: "STOPPED", Version: "2.0.0", ImageUpdatesAvailable: true, CustomApp: true},
			{Name: "plain", State: "RUNNING", Version: "3.0.0"},
		},
		health: stubHealth{
			pools: []truenas.Pool{{Name: "tank", Status: "DEGRADED", Healthy: false, StatusCode: "CORRUPT_LABEL", StatusDetail: strp("a <b>disk</b> is missing"),
				Size: 1000000, Allocated: 333333, Free: 666667, Fragmentation: truenas.FlexFloat{V: 4, Set: true},
				Scan: &truenas.Scan{Function: "SCRUB", State: "FINISHED", StartTime: truenas.Date{Time: t0}, EndTime: truenas.Date{Time: t0.Add(time.Hour)}, Percentage: 99.9995},
				Topology: map[string][]truenas.VDev{"data": {{Name: "mirror-0", Status: "DEGRADED", Children: []truenas.VDev{
					leaf("g1", strp("sda"), "ONLINE", 0, 0, 2), leaf("1234567890", nil, "UNAVAIL", 5, 0, 0)}}}}}},
			scrubs: []truenas.PoolScrub{{PoolName: "tank", Enabled: true, Threshold: 35, Schedule: truenas.Cron{Minute: "00", Hour: "00", Dom: "*", Month: "*", Dow: "7"}}},
			disks: []truenas.Disk{{Name: "sdb", Model: "Example SSD", Size: 480000000000, Type: "SSD"},
				{Name: "sda", Model: "Example HDD", Size: 4000000000000, Type: "HDD", RotationRate: func() *int { v := 7200; return &v }(), Pool: strp("tank")}},
			stats: []truenas.AppStat{
				{Name: "nextcloud", CPUPercent: 3.46, MemoryBytes: 536870912, NetRxPerSec: 1024.4, NetTxPerSec: 512, BlkioRead: 4096, BlkioWrite: 8192},
				{Name: "adguard", CPUPercent: 0.4, MemoryBytes: 104857600, NetRxPerSec: 200, NetTxPerSec: 300, BlkioWrite: 1024}},
			temps: map[string]*float64{"sda": f64(31.04), "sdb": nil},
			tasks: []truenas.SnapshotTask{
				{ID: 2, Dataset: "tank/photos", Recursive: true, Enabled: true, LifetimeValue: 2, LifetimeUnit: "WEEK", NamingSchema: "auto-%Y-%m-%d_%H-%M",
					Schedule: truenas.Cron{Minute: "0", Hour: "*", Dom: "*", Month: "*", Dow: "*"},
					State:    &truenas.SnapshotTaskState{State: "FINISHED", Datetime: truenas.Date{Time: t0}}},
				{ID: 1, Dataset: "apps/nextcloud", Enabled: true, LifetimeValue: 1, LifetimeUnit: "MONTH", NamingSchema: "auto-%Y-%m-%d_%H-%M",
					Schedule: truenas.Cron{Minute: "0", Hour: "0", Dom: "*", Month: "*", Dow: "*"},
					State:    &truenas.SnapshotTaskState{State: "ERROR", Datetime: truenas.Date{Time: t0}, Error: "dataset is busy"}}},
			us: us, uc: truenas.UpdateConfig{Autocheck: true},
			ri:      truenas.RebootInfo{Reasons: []truenas.RebootReason{{Code: "FIRMWARE", Reason: "firmware changed"}}},
			version: "TrueNAS-25.10.8",
			certs:   []truenas.Certificate{{Name: "default", Common: "localhost", Until: "Tue Jan 19 13:07:45 2027"}},
		}}
}

var healthTools = []string{"get_pools", "get_disks", "get_snapshot_tasks", "get_system_status", "list_apps", "get_app_stats"}

func TestHealthToolsGolden(t *testing.T) {
	now := time.Date(2026, 12, 13, 13, 7, 45, 0, time.UTC)
	cs := newRig(t, healthSource(), newStore(t), func(o *Options) { o.Now = func() time.Time { return now } }).session(t)
	for _, name := range healthTools {
		golden(t, name, structured(t, call(t, cs, name, nil)))
	}
}

func TestHealthToolsDescriptions(t *testing.T) {
	cs := newRig(t, healthSource(), newStore(t), nil).session(t)
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range res.Tools {
		switch tl.Name {
		case "get_disks":
			if !strings.Contains(tl.Description, "no SMART API") {
				t.Errorf("get_disks description: %s", tl.Description)
			}
		case "get_snapshot_tasks":
			if !strings.Contains(tl.Description, "count 0 means nothing takes snapshots") {
				t.Errorf("get_snapshot_tasks description: %s", tl.Description)
			}
		}
	}
}

func TestHealthMissingRole(t *testing.T) {
	cases := []struct{ tool, method, role string }{
		{"get_pools", "pool.query", "POOL_READ"},
		{"get_pools", "pool.scrub.query", "POOL_READ"},
		{"get_disks", "disk.query", "DISK_READ"},
		{"get_disks", "disk.temperatures", "REPORTING_READ"},
		{"get_snapshot_tasks", "pool.snapshottask.query", "SNAPSHOT_TASK_READ"},
		{"get_system_status", "update.status", "SYSTEM_UPDATE_READ"},
		{"get_system_status", "update.config", "SYSTEM_UPDATE_READ"},
		{"get_system_status", "system.reboot.info", "SYSTEM_GENERAL_READ"},
		{"get_system_status", "certificate.query", "CERTIFICATE_READ"},
		{"list_apps", "app.query", "APPS_READ"},
		{"get_app_stats", "app.stats", "APPS_READ"},
	}
	for _, c := range cases {
		src := healthSource()
		src.health.err = map[string]error{c.method: &truenas.NotAuthorizedError{Method: c.method}}
		src.appsErr = src.health.err["app.query"]
		cs := newRig(t, src, newStore(t), nil).session(t)
		res := call(t, cs, c.tool, nil)
		want := `{"error":{"code":"missing_role","message":"TrueNAS refused ` + c.method + `: add the ` + c.role + ` role to the service account's privilege"}}`
		if !res.IsError || text(res) != want {
			t.Errorf("%s/%s: %q", c.tool, c.method, text(res))
		}
		// Only that tool fails.
		for _, other := range healthTools {
			if other != c.tool && call(t, cs, other, nil).IsError {
				t.Errorf("%s failed with %s missing", other, c.method)
			}
		}
	}
	golden(t, "error_missing_role", json.RawMessage(`{"error":{"code":"missing_role","message":"TrueNAS refused pool.query: add the POOL_READ role to the service account's privilege"}}`))
}

func TestHealthOtherErrorIsNASError(t *testing.T) {
	src := healthSource()
	src.health.err = map[string]error{"disk.query": errors.New("boom secret detail")}
	res := call(t, newRig(t, src, newStore(t), nil).session(t), "get_disks", nil)
	if !res.IsError || strings.Contains(text(res), "secret") || !strings.Contains(text(res), `"nas_error"`) {
		t.Errorf("got %q", text(res))
	}
}

func TestHealthLinkDown(t *testing.T) {
	src := healthSource()
	src.st = truenas.State{Synced: true, Connected: false, LastSync: t0}
	cs := newRig(t, src, newStore(t), nil).session(t)
	for _, name := range healthTools {
		m := structured(t, call(t, cs, name, nil))
		if m["reachable"] != false || m["count"] != float64(0) || m["last_sync"] != "2026-12-01T10:00:00Z" {
			t.Errorf("%s while down: %v", name, m)
		}
		for k, v := range m {
			if l, ok := v.([]any); ok && len(l) != 0 {
				t.Errorf("%s.%s not empty: %v", name, k, l)
			}
		}
	}
	golden(t, "get_system_status_link_down", structured(t, call(t, cs, "get_system_status", nil)))
	golden(t, "get_pools_link_down", structured(t, call(t, cs, "get_pools", nil)))
	src.st = truenas.State{}
	if m := structured(t, call(t, cs, "get_pools", nil)); m["reachable"] != false || m["last_sync"] != nil {
		t.Errorf("never synced: %v", m)
	}
}

func TestAppStats(t *testing.T) {
	cs := newRig(t, healthSource(), newStore(t), nil).session(t)
	m := structured(t, call(t, cs, "get_app_stats", nil))
	golden(t, "get_app_stats", m)
	if m["count"] != float64(2) || m["apps"].([]any)[0].(map[string]any)["name"] != "adguard" {
		t.Errorf("not sorted by name: %v", m)
	}
	one := structured(t, call(t, cs, "get_app_stats", map[string]any{"name": "nextcloud"}))
	if one["count"] != float64(1) {
		t.Errorf("one app: %v", one)
	}
	res := call(t, cs, "get_app_stats", map[string]any{"name": "nope"})
	if !res.IsError || !strings.Contains(text(res), `"unknown_app"`) {
		t.Errorf("unknown app: %q", text(res))
	}
	golden(t, "error_unknown_app_stats", json.RawMessage(text(res)))
}

type capStub map[string][]changes.CapacitySample

func (c capStub) PoolCapacity(pool string, _ time.Time) ([]changes.CapacitySample, error) {
	return c[pool], nil
}

// series makes n daily samples from 2026-11-01 growing by step bytes per day
// from base.
func series(n int, base, step int64) []changes.CapacitySample {
	var out []changes.CapacitySample
	for i := 0; i < n; i++ {
		out = append(out, changes.CapacitySample{Date: time.Date(2026, 11, 1+i, 0, 0, 0, 0, time.UTC).Format("2006-01-02"),
			Pool: "tank", Allocated: base + int64(i)*step, Size: 1000})
	}
	return out
}

func TestForecast(t *testing.T) {
	ip := func(v int) *int { return &v }
	// size 1000, allocated now 500.
	cases := []struct {
		name    string
		s       []changes.CapacitySample
		alloc   int64
		want    *Forecast
		wantNil bool
	}{
		{name: "too few samples", s: series(6, 400, 10), alloc: 500, wantNil: true},
		{name: "span under 7 days", s: series(7, 400, 10), alloc: 500, wantNil: true},
		{name: "flat", s: series(10, 500, 0), alloc: 500, want: &Forecast{Samples: 10, Days: 9}},
		{name: "growing", s: series(10, 410, 10), alloc: 500, want: &Forecast{Samples: 10, Days: 9, GrowthBytesPerDay: 10,
			DaysTo80: ip(30), DaysTo90: ip(40), DaysToFull: ip(50)}},
		{name: "shrinking", s: series(10, 590, -10), alloc: 500, want: &Forecast{Samples: 10, Days: 9, GrowthBytesPerDay: -10}},
		{name: "80 passed", s: series(10, 810, 10), alloc: 900, want: &Forecast{Samples: 10, Days: 9, GrowthBytesPerDay: 10, DaysToFull: ip(10)}},
		{name: "all passed", s: series(10, 1010, 10), alloc: 1100, want: &Forecast{Samples: 10, Days: 9, GrowthBytesPerDay: 10}},
		{name: "cap", s: series(10, 500, 1), alloc: 509, want: &Forecast{Samples: 10, Days: 9, GrowthBytesPerDay: 1,
			DaysTo80: ip(291), DaysTo90: ip(391), DaysToFull: ip(491)}},
	}
	for _, c := range cases {
		got := forecastOf(c.s, 1000, c.alloc)
		if c.wantNil {
			if got != nil {
				t.Errorf("%s: got %+v, want none", c.name, got)
			}
			continue
		}
		if got == nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
	// The cap: huge size, slow growth.
	got := forecastOf(series(10, 0, 1), 1_000_000_000, 9)
	if got == nil || got.DaysToFull == nil || *got.DaysToFull != 3650 || *got.DaysTo80 != 3650 {
		t.Errorf("cap: %+v", got)
	}
}

func TestGetPoolsForecast(t *testing.T) {
	src := healthSource()
	r := newRig(t, src, newStore(t), func(o *Options) {
		o.Capacity = capStub{"tank": series(10, 100000, 10000)}
		o.Now = func() time.Time { return time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC) }
	})
	m := structured(t, call(t, r.session(t), "get_pools", nil))
	golden(t, "get_pools_forecast", m)
	if m["pools"].([]any)[0].(map[string]any)["forecast"] == nil {
		t.Errorf("no forecast: %v", m)
	}
}

// barrierSource holds every health read until n have started, so only a
// parallel run gets through (D33); a serial run fails by timeout.
type barrierSource struct {
	*stubSource
	n       int32
	started atomic.Int32
	open    chan struct{}
	once    sync.Once
}

func newBarrier(n int32) *barrierSource {
	return &barrierSource{stubSource: &stubSource{st: live()}, n: n, open: make(chan struct{})}
}

func (b *barrierSource) wait() error {
	if b.started.Add(1) >= b.n {
		b.once.Do(func() { close(b.open) })
	}
	select {
	case <-b.open:
		return nil
	case <-time.After(3 * time.Second):
		return errors.New("reads did not overlap")
	}
}
func (b *barrierSource) Pools(ctx context.Context) ([]truenas.Pool, error) {
	if err := b.wait(); err != nil {
		return nil, err
	}
	return b.stubSource.Pools(ctx)
}
func (b *barrierSource) PoolScrubs(ctx context.Context) ([]truenas.PoolScrub, error) {
	if err := b.wait(); err != nil {
		return nil, err
	}
	return b.stubSource.PoolScrubs(ctx)
}
func (b *barrierSource) Disks(ctx context.Context) ([]truenas.Disk, error) {
	if err := b.wait(); err != nil {
		return nil, err
	}
	return b.stubSource.Disks(ctx)
}
func (b *barrierSource) DiskTemperatures(ctx context.Context) (map[string]*float64, error) {
	if err := b.wait(); err != nil {
		return nil, err
	}
	return b.stubSource.DiskTemperatures(ctx)
}
func (b *barrierSource) Version(ctx context.Context) (string, error) {
	if err := b.wait(); err != nil {
		return "", err
	}
	return b.stubSource.Version(ctx)
}
func (b *barrierSource) UpdateStatus(ctx context.Context) (truenas.UpdateStatus, error) {
	if err := b.wait(); err != nil {
		return truenas.UpdateStatus{}, err
	}
	return b.stubSource.UpdateStatus(ctx)
}
func (b *barrierSource) UpdateConfig(ctx context.Context) (truenas.UpdateConfig, error) {
	if err := b.wait(); err != nil {
		return truenas.UpdateConfig{}, err
	}
	return b.stubSource.UpdateConfig(ctx)
}
func (b *barrierSource) RebootInfo(ctx context.Context) (truenas.RebootInfo, error) {
	if err := b.wait(); err != nil {
		return truenas.RebootInfo{}, err
	}
	return b.stubSource.RebootInfo(ctx)
}
func (b *barrierSource) Certificates(ctx context.Context) ([]truenas.Certificate, error) {
	if err := b.wait(); err != nil {
		return nil, err
	}
	return b.stubSource.Certificates(ctx)
}

func TestHealthReadsRunInParallel(t *testing.T) {
	for _, c := range []struct {
		tool string
		n    int32
	}{{"get_system_status", 5}, {"get_pools", 2}, {"get_disks", 2}} {
		t.Run(c.tool, func(t *testing.T) {
			b := newBarrier(c.n)
			r := newRig(t, b, newStore(t), nil)
			res := call(t, r.session(t), c.tool, map[string]any{})
			if res.IsError {
				t.Fatalf("reads ran one after another: %s", text(res))
			}
			if b.started.Load() != c.n {
				t.Fatalf("started %d reads, want %d", b.started.Load(), c.n)
			}
		})
	}
}
