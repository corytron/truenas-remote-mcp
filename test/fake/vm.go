package fake

// VMs, VM logs, jobs listing, timezone and netdata graphs (design §4, D36),
// written out by hand from the shapes of TrueNAS 25.10.8. Every secret the real
// middleware returns to a write role is here on purpose, so a test can prove
// the server never passes it on: the display password, a disk serial in the
// device and in the netdata identifier, and the command_line_args text.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Placeholder secrets a test must never see in any tool output or log.
const (
	DisplayPassword = "display-pass-123"
	DiskSerial      = "SERIAL-SECRET-42"
	QEMUArgsText    = "-secret-arg-text"
)

type vmState struct {
	vms        []map[string]any
	logs       map[int64]string
	tz         string
	dlTokens   map[string]int64
	dlPath     string // non-empty: core.download answers this path instead
	dlRedirect bool
	downloads  int
	disks      int // extra disks in the netdata graph list (SetNetdataDisks)
	maxReply   int // largest netdata_get_data reply, bytes
}

// AddVM adds a VM (placeholder disk, NIC and a SPICE display with a password)
// and returns its id.
func (s *Server) AddVM(name, state string, autostart bool) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := int64(len(s.vmx.vms) + 1)
	dev := func(did int, order int, attrs map[string]any) map[string]any {
		return map[string]any{"id": did, "vm": id, "order": order, "attributes": attrs}
	}
	vm := map[string]any{
		"id": id, "name": name, "description": "", "autostart": autostart, "vcpus": 2, "cores": 2, "threads": 1,
		"memory": 4096, "min_memory": nil, "cpu_mode": "HOST-PASSTHROUGH", "cpu_model": nil, "bootloader": "UEFI",
		"enable_secure_boot": false, "trusted_platform_module": true, "hyperv_enlightenments": true,
		"ensure_display_device": true, "time": "LOCAL", "shutdown_timeout": 90, "command_line_args": QEMUArgsText,
		"uuid": "00000000-0000-0000-0000-000000000000", "display_available": true,
		"status": map[string]any{"state": state, "pid": nil, "domain_state": "SHUTOFF"},
		"devices": []any{
			dev(int(id)*10+1, 1001, map[string]any{"dtype": "DISK", "path": "/dev/zvol/tank/" + name + "-disk", "type": "VIRTIO",
				"logical_sectorsize": nil, "physical_sectorsize": nil, "iotype": "THREADS", "serial": DiskSerial,
				"create_zvol": false, "zvol_name": nil, "zvol_volsize": nil}),
			dev(int(id)*10+2, 1002, map[string]any{"dtype": "NIC", "type": "VIRTIO", "nic_attach": "br0", "mac": "00:00:5e:00:53:01", "trust_guest_rx_filters": false}),
			dev(int(id)*10+3, 1003, map[string]any{"dtype": "DISPLAY", "type": "SPICE", "resolution": "1024x768", "port": 5900, "web_port": 5901,
				"bind": "0.0.0.0", "wait": false, "password": DisplayPassword, "web": true}),
		},
	}
	s.vmx.vms = append(s.vmx.vms, vm)
	return id
}

// SetVMState changes a VM's state.
func (s *Server) SetVMState(name, state string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.vmx.vms {
		if v["name"] == name {
			v["status"] = map[string]any{"state": state, "pid": nil, "domain_state": "SHUTOFF"}
		}
	}
}

// SetVMLog sets the text vm.log_file_download serves for a VM.
func (s *Server) SetVMLog(name, text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.vmx.vms {
		if v["name"] == name {
			if s.vmx.logs == nil {
				s.vmx.logs = map[int64]string{}
			}
			s.vmx.logs[v["id"].(int64)] = text
		}
	}
}

// SetTimezone sets what system.general.config answers.
func (s *Server) SetTimezone(tz string) { s.mu.Lock(); s.vmx.tz = tz; s.mu.Unlock() }

// SetDownloadPath makes core.download answer this path (a hostile one).
func (s *Server) SetDownloadPath(p string) { s.mu.Lock(); s.vmx.dlPath = p; s.mu.Unlock() }

// SetDownloadRedirect makes the download endpoint answer a redirect.
func (s *Server) SetDownloadRedirect(v bool) { s.mu.Lock(); s.vmx.dlRedirect = v; s.mu.Unlock() }

// SetNetdataDisks makes netdata list n disks (named sd0, sd1, ...) instead of two.
func (s *Server) SetNetdataDisks(n int) { s.mu.Lock(); s.vmx.disks = n; s.mu.Unlock() }

// MaxNetdataReply is the size in bytes of the largest netdata_get_data reply.
func (s *Server) MaxNetdataReply() int { s.mu.Lock(); defer s.mu.Unlock(); return s.vmx.maxReply }

// Downloads is how many log downloads were served.
func (s *Server) Downloads() int { s.mu.Lock(); defer s.mu.Unlock(); return s.vmx.downloads }

// AddJob adds a finished or running job to core.get_jobs and returns its id.
func (s *Server) AddJob(method string, arg any, state string, percent float64, desc string, started, finished time.Time) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := int64(len(s.jobs) + 1)
	j := map[string]any{"id": id, "method": method, "arguments": []any{arg, map[string]any{"secret": "job-arg-secret"}}, "state": state,
		"error": nil, "exception": "Traceback: job-secret-trace", "progress": map[string]any{"percent": percent, "description": desc, "extra": nil},
		"time_started": map[string]any{"$date": started.UnixMilli()}, "time_finished": nil}
	if !finished.IsZero() {
		j["time_finished"] = map[string]any{"$date": finished.UnixMilli()}
	}
	if state == "FAILED" {
		j["error"] = "[EFAULT] it failed"
	}
	s.jobs[id] = j
	return id
}

func (s *Server) vmReply(method string, params []json.RawMessage) (any, bool) {
	switch method {
	case "vm.query":
		out := make([]any, 0, len(s.vmx.vms))
		for _, v := range s.vmx.vms {
			b, _ := json.Marshal(v)
			var c map[string]any
			_ = json.Unmarshal(b, &c)
			out = append(out, c)
		}
		return out, true
	case "vm.get_available_memory":
		return int64(32) << 30, true
	case "system.general.config":
		tz := s.vmx.tz
		if tz == "" {
			tz = "America/New_York"
		}
		return map[string]any{"timezone": tz, "ui_certificate": "never-returned"}, true
	case "core.download":
		var m string
		var args []any
		if len(params) > 1 {
			_ = json.Unmarshal(params[0], &m)
			_ = json.Unmarshal(params[1], &args)
		}
		if m != "vm.log_file_download" || len(args) != 1 {
			return nil, true
		}
		id, _ := args[0].(float64)
		if s.vmx.dlTokens == nil {
			s.vmx.dlTokens = map[string]int64{}
		}
		tok := fmt.Sprintf("tok%d", len(s.vmx.dlTokens)+1)
		s.vmx.dlTokens[tok] = int64(id)
		path := fmt.Sprintf("/_download/%d?auth_token=%s", len(s.vmx.dlTokens), tok)
		if s.vmx.dlPath != "" {
			path = s.vmx.dlPath
		}
		return []any{len(s.vmx.dlTokens), path}, true
	case "reporting.netdata_graphs":
		if n := s.vmx.disks; n > 0 {
			ids := []any{}
			for i := 0; i < n; i++ {
				ids = append(ids, fmt.Sprintf("sd%d | Type: SSD | Model: Example | Serial: %s-%d", i, DiskSerial, i))
			}
			return []any{
				map[string]any{"name": "cpu", "identifiers": []any{}},
				map[string]any{"name": "disk", "identifiers": ids},
			}, true
		}
		return []any{
			map[string]any{"name": "cpu", "title": "CPU", "vertical_label": "%", "identifiers": []any{}},
			map[string]any{"name": "memory", "title": "Memory", "vertical_label": "bytes", "identifiers": []any{}},
			map[string]any{"name": "load", "title": "Load", "vertical_label": "", "identifiers": []any{}},
			map[string]any{"name": "interface", "title": "Net", "vertical_label": "", "identifiers": []any{"br0", "eno1"}},
			map[string]any{"name": "disk", "title": "Disk", "vertical_label": "", "identifiers": []any{
				"sda | Type: SSD | Model: Example | Serial: " + DiskSerial, "sdb | Type: HDD | Model: Example | Serial: " + DiskSerial + "-2"}},
		}, true
	case "reporting.netdata_get_data":
		var qs []struct{ Name, Identifier string }
		if len(params) > 0 {
			_ = json.Unmarshal(params[0], &qs)
		}
		out := []any{}
		for _, q := range qs {
			g := map[string]any{"name": q.Name, "identifier": q.Identifier, "start": 1, "end": 2}
			agg := func(names []string, mean, max []float64) {
				m, x := map[string]any{}, map[string]any{}
				for i, n := range names {
					m[n], x[n] = mean[i], max[i]
				}
				g["legend"] = append([]any{"time"}, anys(names)...)
				g["aggregations"] = map[string]any{"mean": m, "max": x, "min": m}
				// Like TrueNAS: 2,999 rows a graph.
				rows := make([]any, 2999)
				for i := range rows {
					row := []any{1700000000 + i}
					for range names {
						row = append(row, 12345+i)
					}
					rows[i] = row
				}
				g["data"] = rows
			}
			switch q.Name {
			case "cpu":
				agg([]string{"cpu", "cpu0"}, []float64{12.34, 50}, []float64{80.5, 99})
			case "memory":
				agg([]string{"available"}, []float64{3e10}, []float64{3.1e10})
			case "load":
				agg([]string{"shortterm", "midterm", "longterm"}, []float64{1.5, 1.2, 1.1}, []float64{3, 2, 1.5})
			case "interface":
				if q.Identifier == "br0" {
					agg([]string{"received", "sent"}, []float64{1000, 500}, []float64{5000, 900})
				} else {
					agg([]string{"received", "sent"}, []float64{10, 5}, []float64{50, 9})
				}
			case "disk":
				if strings.HasPrefix(q.Identifier, "sdb") && s.vmx.disks == 0 {
					agg([]string{"reads", "writes"}, []float64{900, 100}, []float64{2000, 400})
				} else {
					agg([]string{"reads", "writes"}, []float64{1, 2}, []float64{3, 4})
				}
			}
			out = append(out, g)
		}
		return out, true
	}
	return nil, false
}

func anys(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// download serves /_download/<n>?auth_token=...: once per token.
func (s *Server) download(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	tok := r.URL.Query().Get("auth_token")
	id, ok := s.vmx.dlTokens[tok]
	redirect := s.vmx.dlRedirect
	if ok {
		delete(s.vmx.dlTokens, tok)
		s.vmx.downloads++
	}
	text := s.vmx.logs[id]
	s.mu.Unlock()
	switch {
	case redirect:
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	case !ok:
		http.Error(w, "bad token", http.StatusForbidden)
	default:
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(text))
	}
}
