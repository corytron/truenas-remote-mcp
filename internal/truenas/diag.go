package truenas

// Diagnosis reads (design §4, D36): the newest jobs and the netdata graphs.

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"
)

// JobInfo is a core.get_jobs entry as list_jobs shows it. Only the first
// argument is kept, and only when it is a string or an integer; exception
// and logs are never read.
type JobInfo struct {
	ID           int64
	Method       string
	Target       string
	State        string
	Percent      *float64
	Description  string
	Error        string
	TimeStarted  time.Time
	TimeFinished time.Time
}

// UnmarshalJSON decodes a job, dropping what is not kept.
func (j *JobInfo) UnmarshalJSON(b []byte) error {
	var raw struct {
		ID        int64             `json:"id"`
		Method    string            `json:"method"`
		Arguments []json.RawMessage `json:"arguments"`
		State     string            `json:"state"`
		Error     *string           `json:"error"`
		Progress  *struct {
			Percent     *float64 `json:"percent"`
			Description string   `json:"description"`
		} `json:"progress"`
		Started  *Date `json:"time_started"`
		Finished *Date `json:"time_finished"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	*j = JobInfo{ID: raw.ID, Method: raw.Method, State: raw.State}
	if len(raw.Arguments) > 0 {
		var s string
		var n json.Number
		switch a := strings.TrimSpace(string(raw.Arguments[0])); {
		case strings.HasPrefix(a, `"`):
			if json.Unmarshal(raw.Arguments[0], &s) == nil {
				j.Target = s
			}
		case json.Unmarshal(raw.Arguments[0], &n) == nil:
			j.Target = n.String()
		}
	}
	if raw.Error != nil {
		j.Error = *raw.Error
	}
	if raw.Progress != nil {
		j.Percent, j.Description = raw.Progress.Percent, raw.Progress.Description
	}
	if raw.Started != nil {
		j.TimeStarted = raw.Started.Time
	}
	if raw.Finished != nil {
		j.TimeFinished = raw.Finished.Time
	}
	return nil
}

// Jobs runs core.get_jobs for the newest limit jobs of this key (TrueNAS shows
// a session only its own), newest first. No role is needed.
func (c *Client) Jobs(ctx context.Context, limit int) (out []JobInfo, err error) {
	err = c.query(ctx, "core.get_jobs", []any{[]any{}, map[string]any{"order_by": []string{"-id"}, "limit": limit}}, &out)
	return
}

// Series is one graph column: its legend name and its mean and peak over the
// window.
type Series struct {
	Name string
	Mean float64
	Peak float64
}

// Graph is one netdata graph of one thing (an interface, a disk, or the
// whole system): its columns' mean and peak over the window.
type Graph struct {
	Name   string // "cpu", "br0", "sda": never an identifier's serial part
	Series []Series
}

// ShortName is an identifier up to its first " | ": TrueNAS appends disk
// type, model and serial after it.
func ShortName(id string) string {
	if i := strings.Index(id, " | "); i >= 0 {
		id = id[:i]
	}
	return id
}

type netdataGraph struct {
	Name        string   `json:"name"`
	Identifiers []string `json:"identifiers"`
}

type netdataData struct {
	Name         string   `json:"name"`
	Identifier   string   `json:"identifier"`
	Legend       []string `json:"legend"`
	Aggregations struct {
		Mean map[string]float64 `json:"mean"`
		Max  map[string]float64 `json:"max"`
	} `json:"aggregations"`
}

// Report is the system load over a window.
type Report struct {
	CPU, Memory, Load []Series
	Interfaces, Disks []Graph
}

// Report reads cpu, memory, load and every interface and disk graph for the
// last minutes (REPORTING_READ). Identifiers go to TrueNAS as given and come
// back only as ShortName.
func (c *Client) Report(ctx context.Context, minutes int) (Report, error) {
	var graphs []netdataGraph
	if err := c.query(ctx, "reporting.netdata_graphs", []any{}, &graphs); err != nil {
		return Report{}, err
	}
	type q struct {
		Name string `json:"name"`
		ID   string `json:"identifier,omitempty"`
	}
	var qs []q
	for _, g := range graphs {
		switch g.Name {
		case "cpu", "memory", "load":
			qs = append(qs, q{Name: g.Name})
		case "interface", "disk":
			for _, id := range g.Identifiers {
				qs = append(qs, q{Name: g.Name, ID: id})
			}
		}
	}
	now := time.Now()
	win := map[string]int64{"start": now.Add(-time.Duration(minutes) * time.Minute).Unix(), "end": now.Unix()}
	var data []netdataData
	if err := c.query(ctx, "reporting.netdata_get_data", []any{qs, win}, &data); err != nil {
		return Report{}, err
	}
	var r Report
	for _, d := range data {
		var ss []Series
		for _, l := range d.Legend {
			if l == "time" {
				continue
			}
			mean, ok := d.Aggregations.Mean[l]
			if !ok {
				continue
			}
			ss = append(ss, Series{Name: l, Mean: mean, Peak: d.Aggregations.Max[l]})
		}
		switch d.Name {
		case "cpu":
			r.CPU = ss[:min(1, len(ss))] // the "cpu" total, not each core
		case "memory":
			r.Memory = ss
		case "load":
			r.Load = ss
		case "interface":
			r.Interfaces = append(r.Interfaces, Graph{Name: ShortName(d.Identifier), Series: ss})
		case "disk":
			r.Disks = append(r.Disks, Graph{Name: ShortName(d.Identifier), Series: ss})
		}
	}
	busy := func(gs []Graph) {
		sort.SliceStable(gs, func(i, j int) bool { return sum(gs[i]) > sum(gs[j]) })
	}
	busy(r.Interfaces)
	busy(r.Disks)
	return r, nil
}

func sum(g Graph) (t float64) {
	for _, s := range g.Series {
		t += s.Mean
	}
	return
}
