package changes

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/truenas"
)

// Source is the part of *truenas.Client the tracker reads.
type Source interface {
	Snapshot() ([]truenas.Alert, uint64, truenas.State)
	Apps(ctx context.Context) ([]truenas.App, error)
	Pools(ctx context.Context) ([]truenas.Pool, error)
	SnapshotTasks(ctx context.Context) ([]truenas.SnapshotTask, error)
	UpdateStatus(ctx context.Context) (truenas.UpdateStatus, error)
	RebootInfo(ctx context.Context) (truenas.RebootInfo, error)
	Certificates(ctx context.Context) ([]truenas.Certificate, error)
	VMs(ctx context.Context) ([]truenas.VM, error)
}

// HealthInterval is how often health facts are polled (design §6, D31).
const HealthInterval = 15 * time.Minute

// HealthReads is the outcome of one health poll: each source's data and
// whether its read(s) worked. A nil *HealthReads means health was not polled.
type HealthReads struct {
	Pools    []truenas.Pool
	PoolsOK  bool
	Tasks    []truenas.SnapshotTask
	TasksOK  bool
	Update   truenas.UpdateStatus
	Reboot   truenas.RebootInfo
	SystemOK bool // both Update and Reboot read
	Certs    []truenas.Certificate
	CertsOK  bool
}

// Tracker feeds Source observations into a Store.
type Tracker struct {
	Store  *Store
	Source Source
	Log    *slog.Logger
	Now    func() time.Time // default time.Now
	// Grace is how long after the first Poll an unsynced client is still
	// "starting" rather than unreachable. Default 5 minutes.
	Grace      time.Duration
	started    time.Time
	lastHealth time.Time
	vmDenied   bool // vm.query was refused: logged once, not polled again until it works
}

// BuildInput maps a client snapshot (and app list, if the query worked) to
// a Step input. It is the only place TrueNAS types meet the pure core.
func BuildInput(at time.Time, down bool, alerts []truenas.Alert, st truenas.State, apps []truenas.App, appsOK bool, h *HealthReads) Input {
	in := Input{At: at.Unix(), Live: st.Live(), Down: down && !st.Live()}
	if !in.Live {
		return in
	}
	for _, a := range alerts {
		id := a.UUID
		if id == "" {
			id = a.ID
		}
		in.Alerts = append(in.Alerts, Alert{ID: id, Level: a.Level, Klass: a.Klass, Dismissed: a.Dismissed})
	}
	if appsOK {
		in.UpdatesOK = true
		for _, a := range apps {
			v := ""
			if a.LatestVersion != nil {
				v = *a.LatestVersion
			}
			if a.UpgradeAvailable {
				in.Updates = append(in.Updates, Update{Name: a.Name, Kind: "upgrade", Version: v})
			}
			if a.ImageUpdatesAvailable {
				in.Updates = append(in.Updates, Update{Name: a.Name, Kind: "image", Version: v})
			}
		}
	}
	in.addFacts(at, apps, appsOK, h)
	return in
}

// Fact sources (Fact.Type values).
const (
	FactPool         = "pool"
	FactSnapshotTask = "snapshot_task"
	FactSystem       = "system"
	FactCertificate  = "certificate"
	FactApp          = "app"
	FactVM           = "vm"
)

// AddVMFacts adds the state fact of each VM (design §6, D36) and names the
// source. Call it only when vm.query worked; otherwise the stored facts stay.
func (in *Input) AddVMFacts(vms []truenas.VM) {
	if !in.Live {
		return
	}
	in.FactSources = append(in.FactSources, FactVM)
	for _, v := range vms {
		in.Facts = append(in.Facts, Fact{Type: FactVM, Subject: v.Name, Fact: "state", Value: v.Status.State})
	}
}

// addFacts derives the coarse health facts (design §6 table). The capacity
// and certificate bands use at, the injected clock.
func (in *Input) addFacts(at time.Time, apps []truenas.App, appsOK bool, h *HealthReads) {
	add := func(t, subject, fact, value string) {
		in.Facts = append(in.Facts, Fact{Type: t, Subject: subject, Fact: fact, Value: value})
	}
	if appsOK {
		in.FactSources = append(in.FactSources, FactApp)
		for _, a := range apps {
			add(FactApp, a.Name, "state", a.State)
		}
	}
	if h == nil {
		return
	}
	if h.PoolsOK {
		in.FactSources = append(in.FactSources, FactPool)
		for _, p := range h.Pools {
			add(FactPool, p.Name, "status", p.Status)
			if sc := p.Scan; sc != nil && sc.Function == "SCRUB" && sc.State == "FINISHED" && !sc.EndTime.IsZero() {
				add(FactPool, p.Name, "scrub", sc.EndTime.UTC().Format(time.RFC3339)+" errors="+strconv.FormatInt(sc.Errors, 10))
			}
			add(FactPool, p.Name, "capacity", capacityBand(p.Allocated, p.Size))
		}
	}
	if h.TasksOK {
		in.FactSources = append(in.FactSources, FactSnapshotTask)
		for _, t := range h.Tasks {
			v := "ok"
			if t.State != nil && t.State.State == "ERROR" {
				v = "error"
			}
			add(FactSnapshotTask, t.Dataset+"#"+strconv.Itoa(t.ID), "state", v)
		}
	}
	if h.SystemOK {
		in.FactSources = append(in.FactSources, FactSystem)
		v := "none"
		switch {
		case h.Update.Code == "ERROR":
			v = "unknown" // TrueNAS could not check: not "no update" (D31)
		case h.Update.Status != nil && h.Update.Status.NewVersion != nil && h.Update.Status.NewVersion.Version != "":
			v = h.Update.Status.NewVersion.Version
		}
		add(FactSystem, "truenas", "update", v)
		r := "no"
		if len(h.Reboot.Reasons) > 0 {
			r = "required"
		}
		add(FactSystem, "truenas", "reboot", r)
	}
	if h.CertsOK {
		in.FactSources = append(in.FactSources, FactCertificate)
		for _, c := range h.Certs {
			add(FactCertificate, c.Name, "expiry", certBand(c, at))
		}
	}
}

// capacityBand: critical at 90% or more, high at 80% or more, else normal.
func capacityBand(allocated, size int64) string {
	switch {
	case size > 0 && allocated*100 >= size*90:
		return "critical"
	case size > 0 && allocated*100 >= size*80:
		return "high"
	}
	return "normal"
}

// certBand: expired, expiring (30 days or fewer left), ok, or unknown when
// the date is unreadable and TrueNAS does not say it expired.
func certBand(c truenas.Certificate, at time.Time) string {
	u, ok := parseCertTime(c.Until)
	switch {
	case c.Expired || (ok && !u.After(at)):
		return "expired"
	case !ok:
		return "unknown"
	case u.Sub(at) <= 30*24*time.Hour:
		return "expiring"
	}
	return "ok"
}

// parseCertTime parses TrueNAS's C-locale certificate time, in UTC.
func parseCertTime(s string) (time.Time, bool) {
	f := strings.Join(strings.Fields(s), " ")
	t, err := time.Parse("Mon Jan _2 15:04:05 2006", f)
	if err != nil {
		t, err = time.Parse("Mon Jan 2 15:04:05 2006", f)
	}
	return t, err == nil
}

// readHealth reads every health source; a failed source is simply not OK.
func (t *Tracker) readHealth(ctx context.Context) *HealthReads {
	h := &HealthReads{}
	fail := func(what string, err error) {
		if t.Log != nil {
			t.Log.Warn(fmt.Sprintf("%s failed; its health facts left as is", what), "err", err)
		}
	}
	// The reads are independent and the connection matches answers by id, so
	// they run at the same time (D33); each keeps its own flag and log line.
	var pErr, tErr, uErr, rErr, cErr error
	var wg sync.WaitGroup
	run := func(f func()) {
		wg.Add(1)
		go func() { defer wg.Done(); f() }()
	}
	run(func() { h.Pools, pErr = t.Source.Pools(ctx) })
	run(func() { h.Tasks, tErr = t.Source.SnapshotTasks(ctx) })
	run(func() { h.Update, uErr = t.Source.UpdateStatus(ctx) })
	run(func() { h.Reboot, rErr = t.Source.RebootInfo(ctx) })
	run(func() { h.Certs, cErr = t.Source.Certificates(ctx) })
	wg.Wait()
	if pErr != nil {
		fail("pool.query", pErr)
	} else {
		h.PoolsOK = true
	}
	if tErr != nil {
		fail("pool.snapshottask.query", tErr)
	} else {
		h.TasksOK = true
	}
	if uErr != nil {
		fail("update.status", uErr)
	} else if rErr != nil {
		fail("system.reboot.info", rErr)
	} else {
		h.SystemOK = true
	}
	if cErr != nil {
		fail("certificate.query", cErr)
	} else {
		h.CertsOK = true
	}
	return h
}

// Poll observes once and applies it.
func (t *Tracker) Poll(ctx context.Context) ([]Entry, error) {
	now := time.Now
	if t.Now != nil {
		now = t.Now
	}
	if t.started.IsZero() {
		t.started = now()
	}
	grace := t.Grace
	if grace <= 0 {
		grace = 5 * time.Minute
	}
	alerts, _, st := t.Source.Snapshot()
	down := st.Synced || now().Sub(t.started) >= grace
	var apps []truenas.App
	appsOK := false
	if st.Live() {
		var err error
		if apps, err = t.Source.Apps(ctx); err == nil {
			appsOK = true
		} else if t.Log != nil {
			t.Log.Warn("app.query failed; update set left as is", "err", err)
		}
	}
	var h *HealthReads
	if st.Live() && (t.lastHealth.IsZero() || now().Sub(t.lastHealth) >= HealthInterval) {
		t.lastHealth = now()
		h = t.readHealth(ctx)
		if h.PoolsOK {
			var cs []CapacitySample
			for _, p := range h.Pools {
				cs = append(cs, CapacitySample{Pool: p.Name, Allocated: p.Allocated, Size: p.Size})
			}
			if err := t.Store.RecordCapacity(now(), cs); err != nil && t.Log != nil {
				t.Log.Warn("capacity sample failed", "err", err)
			}
		}
	}
	in := BuildInput(now(), down, alerts, st, apps, appsOK, h)
	if st.Live() {
		if vms, ok := t.readVMs(ctx); ok {
			in.AddVMFacts(vms)
		}
	}
	return t.Store.Apply(in)
}

// readVMs reads the VMs for their state facts. A key without the VM role is
// an unpolled source: one log line, then quiet; any other failure is logged
// each time like app.query and leaves the stored facts as they are.
func (t *Tracker) readVMs(ctx context.Context) ([]truenas.VM, bool) {
	vms, err := t.Source.VMs(ctx)
	if err == nil {
		t.vmDenied = false
		return vms, true
	}
	if errors.Is(err, truenas.ErrNotAuthorized) {
		if !t.vmDenied && t.Log != nil {
			t.Log.Warn("vm.query refused: add the VM_DEVICE_READ role to the service account to track VM state; VM health facts are off")
		}
		t.vmDenied = true
		return nil, false
	}
	if t.Log != nil {
		t.Log.Warn("vm.query failed; VM facts left as is", "err", err)
	}
	return nil, false
}

// Run polls every interval until ctx ends.
func (t *Tracker) Run(ctx context.Context, interval time.Duration) {
	tk := time.NewTicker(interval)
	defer tk.Stop()
	for {
		if _, err := t.Poll(ctx); err != nil && t.Log != nil {
			t.Log.Error("change poll failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
		}
	}
}
