package mcp

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/changes"
	"github.com/corytron/truenas-remote-mcp/internal/truenas"
)

func overviewSource() *stubSource {
	s := healthSource()
	s.alerts = []truenas.Alert{alert("a1", "Smart", "WARNING", "disk warm"), alert("a2", "Pool", "CRITICAL", "pool bad"), alert("a3", "X", "INFO", "hello")}
	return s
}

var ovNow = time.Date(2026, 12, 13, 13, 7, 45, 0, time.UTC)

func ovRig(t *testing.T, src Source) (*changes.Store, func(string) map[string]any) {
	st := newStore(t)
	cs := newRig(t, src, st, func(o *Options) { o.Now = func() time.Time { return ovNow } }).session(t)
	return st, func(n string) map[string]any { return structured(t, call(t, cs, n, nil)) }
}

func TestOverviewGolden(t *testing.T) {
	_, get := ovRig(t, overviewSource())
	m := get("get_overview")
	golden(t, "get_overview", m)
	if m["reachable"] != true || len(m["errors"].([]any)) != 0 {
		t.Fatalf("%v", m)
	}
	// The parts match the detailed tools.
	al := get("list_alerts")["alerts"].([]any)
	items := m["alerts"].(map[string]any)["items"].([]any)
	if fmt.Sprint(al) != fmt.Sprint(items) {
		t.Fatalf("alerts differ:\n%v\n%v", al, items)
	}
	pools := m["pools"].([]any)[0].(map[string]any)
	if _, has := pools["unhealthy_devices"]; has || pools["used_percent"] != get("get_pools")["pools"].([]any)[0].(map[string]any)["used_percent"] {
		t.Fatalf("pool part: %v", pools)
	}
}

func TestOverviewMixedFailure(t *testing.T) {
	s := overviewSource()
	s.health.err = map[string]error{
		"pool.query":              &truenas.NotAuthorizedError{Method: "pool.query"},
		"pool.snapshottask.query": errors.New("boom"),
	}
	s.appsErr = errors.New("apps down")
	_, get := ovRig(t, s)
	res := get("get_overview")
	golden(t, "get_overview_mixed", res)
	got := map[string]string{}
	for _, e := range res["errors"].([]any) {
		e := e.(map[string]any)
		got[e["part"].(string)] = e["code"].(string)
	}
	want := map[string]string{"pools": "missing_role", "snapshot_tasks": "nas_error", "apps": "nas_error", "app_updates": "nas_error"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("errors %v, want %v", got, want)
	}
	// The healthy parts are still there, and failed lists are [] not null.
	if len(res["alerts"].(map[string]any)["items"].([]any)) != 3 || res["system"].(map[string]any)["version"] != "TrueNAS-25.10.8" {
		t.Fatalf("healthy parts: %v", res)
	}
	if res["pools"] == nil || len(res["pools"].([]any)) != 0 {
		t.Fatalf("pools %v", res["pools"])
	}
}

func TestOverviewLinkDown(t *testing.T) {
	s := overviewSource()
	s.st = truenas.State{Synced: true, Connected: false}
	st, get := ovRig(t, s)
	_ = st
	m := get("get_overview")
	if m["reachable"] != false || len(m["errors"].([]any)) != 0 {
		t.Fatalf("%v", m)
	}
	for _, k := range []string{"pools", "errors"} {
		if m[k] == nil {
			t.Fatalf("%s is null", k)
		}
	}
	if m["alerts"].(map[string]any)["items"] == nil || m["changes"].(map[string]any)["latest"] == nil {
		t.Fatalf("nulls: %v", m)
	}
}

func TestOverviewPartsReadConcurrently(t *testing.T) {
	b := newBarrier(5) // pools, scrubs, version, update status and config at once
	b.stubSource = overviewSource()
	_, get := ovRig(t, b)
	m := get("get_overview")
	if len(m["errors"].([]any)) != 0 {
		t.Fatalf("parts were not read at the same time: %v", m["errors"])
	}
}
