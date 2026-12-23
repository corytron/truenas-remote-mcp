package mcp

// get_overview (design §5, D35): one call for "what is going on". It runs
// the same readers as list_alerts, list_app_updates, list_apps,
// get_system_status, get_pools, get_snapshot_tasks and the journal, all at
// the same time, and answers with their shapes in short form. A part that
// fails is named in errors[] and left empty; the call still succeeds.

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/truenas"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// Overview limits.
const (
	OverviewItems      = 10
	OverviewLatest     = 5
	OverviewCertDays   = 30
	overviewChangeSpan = 24 * time.Hour
)

// OverviewAlerts is the alert part.
type OverviewAlerts struct {
	Counts []LevelCount `json:"counts" jsonschema:"alerts per level, most severe first"`
	Items  []Alert      `json:"items" jsonschema:"most severe first, at most 10"`
}

// LevelCount is how many alerts have one level. Counts are lists, not maps:
// claude.ai drops a tool whose schema has a map (#129).
type LevelCount struct {
	Level string `json:"level"`
	Count int    `json:"count"`
}

// StateCount is how many apps are in one state.
type StateCount struct {
	State string `json:"state"`
	Count int    `json:"count"`
}

// OverviewUpdates is the app update part.
type OverviewUpdates struct {
	Count int         `json:"count"`
	Apps  []AppUpdate `json:"apps" jsonschema:"at most 10"`
}

// OverviewApp is an app that is not running.
type OverviewApp struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

// OverviewApps is the app part.
type OverviewApps struct {
	Count      int           `json:"count"`
	ByState    []StateCount  `json:"by_state" jsonschema:"apps per state, most first"`
	NotRunning []OverviewApp `json:"not_running" jsonschema:"apps not RUNNING, at most 10"`
}

// OverviewSystem is the system part.
type OverviewSystem struct {
	Version              string         `json:"version"`
	UpdateAvailable      bool           `json:"update_available"`
	RebootRequired       bool           `json:"reboot_required"`
	RebootReasons        []RebootReason `json:"reboot_reasons"`
	CertificatesExpiring []Certificate  `json:"certificates_expiring" jsonschema:"expiring within 30 days, soonest first"`
}

// OverviewPool is a pool without devices or scrub detail.
type OverviewPool struct {
	Name        string    `json:"name"`
	Status      string    `json:"status"`
	Healthy     bool      `json:"healthy"`
	UsedPercent float64   `json:"used_percent"`
	Forecast    *Forecast `json:"forecast,omitempty"`
}

// OverviewTasks is the snapshot task part.
type OverviewTasks struct {
	Count  int            `json:"count"`
	Failed []SnapshotTask `json:"failed" jsonschema:"tasks whose last run failed, at most 10"`
}

// OverviewChanges is the journal part.
type OverviewChanges struct {
	Count24h int      `json:"count_24h"`
	Latest   []Change `json:"latest" jsonschema:"the newest 5 entries, newest first"`
}

// OverviewError names a part that could not be read.
type OverviewError struct {
	Part string `json:"part"`
	Code string `json:"code"`
}

// GetOverviewOut is the get_overview result.
type GetOverviewOut struct {
	Link
	Alerts        OverviewAlerts  `json:"alerts"`
	AppUpdates    OverviewUpdates `json:"app_updates"`
	Apps          OverviewApps    `json:"apps"`
	System        OverviewSystem  `json:"system"`
	Pools         []OverviewPool  `json:"pools"`
	SnapshotTasks OverviewTasks   `json:"snapshot_tasks"`
	VMs           OverviewVMs     `json:"vms"`
	Changes       OverviewChanges `json:"changes"`
	Errors        []OverviewError `json:"errors" jsonschema:"parts that could not be read, with a code; empty when all were read"`
}

const overviewDescription = "Start here for a general question (\"what is going on\", \"anything wrong\"): alerts, app updates, app states, VMs, system and certificates, pools, snapshot tasks and recent changes in one call. " +
	"Parts that failed are listed in errors; use the detailed tools for more. " + untrustedShort

func partCode(err error) string {
	var te *toolError
	if errors.As(err, &te) {
		return te.Code
	}
	return CodeInternal
}

func (t *tools) getOverview(ctx context.Context, req *sdk.CallToolRequest, _ struct{}) (*sdk.CallToolResult, GetOverviewOut, error) {
	_, _, st := t.src.Snapshot()
	out := GetOverviewOut{Link: t.link(st), Errors: []OverviewError{}, Pools: []OverviewPool{}}
	out.Alerts = OverviewAlerts{Counts: []LevelCount{}, Items: []Alert{}}
	out.AppUpdates.Apps = []AppUpdate{}
	out.Apps = OverviewApps{ByState: []StateCount{}, NotRunning: []OverviewApp{}}
	out.System = OverviewSystem{RebootReasons: []RebootReason{}, CertificatesExpiring: []Certificate{}}
	out.SnapshotTasks.Failed = []SnapshotTask{}
	out.Changes.Latest = []Change{}
	out.VMs = OverviewVMs{ByState: []StateCount{}, StoppedAutostart: []string{}}

	var (
		al   ListAlertsOut
		up   ListAppUpdatesOut
		ap   ListAppsOut
		sys  GetSystemStatusOut
		pl   GetPoolsOut
		tk   GetSnapshotTasksOut
		errs [8]error
		jn   struct {
			n      int
			latest []Change
		}
	)
	parts := [...]string{"alerts", "app_updates", "apps", "system", "pools", "snapshot_tasks", "changes", "vms"}
	forEachLimit(len(parts), 0, func(i int) {
		switch i {
		case 0:
			_, al, errs[0] = t.listAlerts(ctx, req, struct{}{})
		case 1:
			_, up, errs[1] = t.listAppUpdates(ctx, req, struct{}{})
		case 2:
			_, ap, errs[2] = t.listApps(ctx, req, struct{}{})
		case 3:
			_, sys, errs[3] = t.getSystemStatus(ctx, req, struct{}{})
		case 4:
			_, pl, errs[4] = t.getPools(ctx, req, struct{}{})
		case 5:
			_, tk, errs[5] = t.getSnapshotTasks(ctx, req, struct{}{})
		case 7:
			var vms []truenas.VM
			if _, _, st := t.src.Snapshot(); !st.Live() {
				return
			}
			var err error
			if vms, err = t.src.VMs(ctx); err != nil {
				errs[7] = t.healthErr("get_overview", err)
				return
			}
			out.VMs = overviewVMs(vms)
		case 6:
			n, es, err := t.j.Recent(t.now().Add(-overviewChangeSpan), OverviewLatest)
			if err != nil {
				t.log.Error("get_overview: journal read failed", "err", err)
				errs[6] = &toolError{CodeInternal, "the change journal could not be read"}
				return
			}
			jn.n = n
			live := map[string]truenas.Alert{}
			if as, _, jst := t.src.Snapshot(); jst.Live() {
				for _, a := range as {
					live[a.Ident()] = a
				}
			}
			for _, e := range es {
				jn.latest = append(jn.latest, convChange(e, live))
			}
		}
	})
	for i, err := range errs {
		if err != nil {
			out.Errors = append(out.Errors, OverviewError{Part: parts[i], Code: partCode(err)})
		}
	}
	failed := func(i int) bool { return errs[i] != nil }

	if !failed(0) {
		// al.Alerts is most severe first, so first appearance keeps that order.
		for _, a := range al.Alerts {
			found := false
			for i := range out.Alerts.Counts {
				if out.Alerts.Counts[i].Level == a.Level {
					out.Alerts.Counts[i].Count++
					found = true
					break
				}
			}
			if !found {
				out.Alerts.Counts = append(out.Alerts.Counts, LevelCount{Level: a.Level, Count: 1})
			}
		}
		out.Alerts.Items = append(out.Alerts.Items, al.Alerts[:min(OverviewItems, len(al.Alerts))]...)
	}
	if !failed(1) {
		out.AppUpdates.Count = up.Count
		out.AppUpdates.Apps = append(out.AppUpdates.Apps, up.Updates[:min(OverviewItems, len(up.Updates))]...)
	}
	if !failed(2) {
		out.Apps.Count = ap.Count
		by := map[string]int{}
		for _, a := range ap.Apps {
			by[a.State]++
			if a.State != "RUNNING" && len(out.Apps.NotRunning) < OverviewItems {
				out.Apps.NotRunning = append(out.Apps.NotRunning, OverviewApp{Name: a.Name, State: a.State})
			}
		}
		for st, n := range by {
			out.Apps.ByState = append(out.Apps.ByState, StateCount{State: st, Count: n})
		}
		sort.Slice(out.Apps.ByState, func(i, j int) bool {
			a, b := out.Apps.ByState[i], out.Apps.ByState[j]
			if a.Count != b.Count {
				return a.Count > b.Count
			}
			return a.State < b.State
		})
	}
	if !failed(3) {
		out.System.Version, out.System.UpdateAvailable = sys.Version, sys.Update.Available
		out.System.RebootRequired = sys.RebootRequired
		out.System.RebootReasons = append(out.System.RebootReasons, sys.RebootReasons...)
		for _, c := range sys.Certificates {
			if c.DaysLeft != nil && *c.DaysLeft <= OverviewCertDays {
				out.System.CertificatesExpiring = append(out.System.CertificatesExpiring, c)
			}
		}
	}
	if !failed(4) {
		for _, p := range pl.Pools {
			out.Pools = append(out.Pools, OverviewPool{Name: p.Name, Status: p.Status, Healthy: p.Healthy, UsedPercent: p.UsedPercent, Forecast: p.Forecast})
		}
	}
	if !failed(5) {
		out.SnapshotTasks.Count = tk.Count
		for _, s := range tk.Tasks {
			if (s.State == "ERROR" || s.Error != "") && len(out.SnapshotTasks.Failed) < OverviewItems {
				out.SnapshotTasks.Failed = append(out.SnapshotTasks.Failed, s)
			}
		}
	}
	if !failed(6) {
		out.Changes.Count24h, out.Changes.Latest = jn.n, append(out.Changes.Latest, jn.latest...)
	}
	sort.SliceStable(out.Errors, func(i, j int) bool { return out.Errors[i].Part < out.Errors[j].Part })
	return nil, out, nil
}
