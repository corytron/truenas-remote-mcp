package changes

import (
	"context"
	"log/slog"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/truenas"
)

// Source is the part of *truenas.Client the tracker reads.
type Source interface {
	Snapshot() ([]truenas.Alert, uint64, truenas.State)
	Apps(ctx context.Context) ([]truenas.App, error)
}

// Tracker feeds Source observations into a Store.
type Tracker struct {
	Store  *Store
	Source Source
	Log    *slog.Logger
	Now    func() time.Time // default time.Now
	// Grace is how long after the first Poll an unsynced client is still
	// "starting" rather than unreachable. Default 5 minutes.
	Grace   time.Duration
	started time.Time
}

// BuildInput maps a client snapshot (and app list, if the query worked) to
// a Step input. It is the only place TrueNAS types meet the pure core.
func BuildInput(at time.Time, down bool, alerts []truenas.Alert, st truenas.State, apps []truenas.App, appsOK bool) Input {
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
	return in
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
	return t.Store.Apply(BuildInput(now(), down, alerts, st, apps, appsOK))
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
