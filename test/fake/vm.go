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
	"slices"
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

	// D37 knobs.
	startErr    string // vm.start fails with this ENOMEM message
	ignoreStop  bool   // vm.stop succeeds but the guest keeps running
	echoInput   bool   // vm.update and vm.device.* fail with the input echoed
	failDevAt   int    // the nth vm.device.create fails (1-based)
	devCreates  int
	nextDevID   int64
	freeZvols   []string // zvols nothing uses yet (disk_choices); full paths, "+" spelling
	truncations int
	convertAs   int64 // non-zero: vm.device.convert answers this job id (a full queue)
	disks       int   // extra disks in the netdata graph list (SetNetdataDisks)
	maxReply    int   // largest netdata_get_data reply, bytes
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

// AddFreeZvol makes a zvol (a dataset name such as "tank/my disk") exist with
// nothing attached: disk_choices lists it. Its path is stored, like TrueNAS
// does, with "+" for a space.
func (s *Server) AddFreeZvol(name string) {
	s.mu.Lock()
	s.vmx.freeZvols = append(s.vmx.freeZvols, zvolPath(name))
	s.mu.Unlock()
}

// SetConvertAnswerJob makes vm.device.convert answer this existing job's id
// without starting one, as TrueNAS does for a third convert when one runs and
// one is queued (lock_queue_size 1).
func (s *Server) SetConvertAnswerJob(id int64) { s.mu.Lock(); s.vmx.convertAs = id; s.mu.Unlock() }

func zvolPath(name string) string {
	return "/dev/zvol/" + strings.ReplaceAll(strings.TrimPrefix(name, "/dev/zvol/"), " ", "+")
}

// normAttrs applies TrueNAS's own spelling to a device's attributes.
func normAttrs(a map[string]any) {
	if p, ok := a["path"].(string); ok && strings.HasPrefix(p, "/dev/zvol/") {
		a["path"] = zvolPath(p)
	}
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

// SetVMStartError makes vm.start fail with ENOMEM and this message.
func (s *Server) SetVMStartError(msg string) { s.mu.Lock(); s.vmx.startErr = msg; s.mu.Unlock() }

// SetVMIgnoreStop makes vm.stop succeed while the guest stays RUNNING.
func (s *Server) SetVMIgnoreStop(v bool) { s.mu.Lock(); s.vmx.ignoreStop = v; s.mu.Unlock() }

// SetVMEchoInput makes vm.update and vm.device.create/update fail with a
// validation error that echoes the whole input, as the middleware can.
func (s *Server) SetVMEchoInput(v bool) { s.mu.Lock(); s.vmx.echoInput = v; s.mu.Unlock() }

// FailDeviceCreate makes the nth vm.device.create call fail (0 = never).
func (s *Server) FailDeviceCreate(n int) {
	s.mu.Lock()
	s.vmx.failDevAt, s.vmx.devCreates = n, 0
	s.mu.Unlock()
}

// VMState is a VM's state ("" when there is no such VM).
func (s *Server) VMState(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.vmx.vms {
		if v["name"] == name {
			return v["status"].(map[string]any)["state"].(string)
		}
	}
	return ""
}

// VMExists says whether a VM of that name exists.
func (s *Server) VMExists(name string) bool { return s.VMState(name) != "" }

func numEq(a any, id int64) bool {
	switch n := a.(type) {
	case int:
		return int64(n) == id
	case int64:
		return n == id
	case float64:
		return int64(n) == id
	}
	return false
}

func (s *Server) vmByID(id int64) map[string]any {
	for _, v := range s.vmx.vms {
		if numEq(v["id"], id) {
			return v
		}
	}
	return nil
}

func (s *Server) vmDevice(devID int64) (vm, dev map[string]any) {
	for _, v := range s.vmx.vms {
		for _, d := range v["devices"].([]any) {
			if numEq(d.(map[string]any)["id"], devID) {
				return v, d.(map[string]any)
			}
		}
	}
	return nil, nil
}

func (s *Server) vmState(v map[string]any) string {
	return v["status"].(map[string]any)["state"].(string)
}

func (s *Server) setState(v map[string]any, st string) {
	v["status"] = map[string]any{"state": st, "pid": nil, "domain_state": "SHUTOFF"}
}

func (s *Server) recordWrite(method string, params []json.RawMessage) {
	s.writes = append(s.writes, Call{Method: method, Params: params})
}

func fakeID(raw json.RawMessage) int64 {
	var f float64
	_ = json.Unmarshal(raw, &f)
	return int64(f)
}

// vmWriteReply answers the D37 writes and choice reads. The caller holds s.mu.
func (s *Server) vmWriteReply(method string, params []json.RawMessage) (any, map[string]any, bool) {
	fail := func(code int, msg, errname string) (any, map[string]any, bool) {
		return nil, rpcErr(code, msg, errname), true
	}
	echo := func() string {
		b, _ := json.Marshal(params)
		return "[EINVAL] input: " + string(b)
	}
	direct := func(res any) (any, map[string]any, bool) {
		if s.dropWriteReply {
			return dropReply, nil, true
		}
		return res, nil, true
	}
	var id int64
	if len(params) > 0 && !strings.HasPrefix(method, "vm.create") {
		id = fakeID(params[0])
	}
	switch method {
	case "vm.device.nic_attach_choices":
		return map[string]any{"br0": "br0", "eno1": "eno1"}, nil, true
	case "vm.device.bind_choices":
		return map[string]any{"0.0.0.0": "0.0.0.0", "192.0.2.10": "192.0.2.10"}, nil, true
	case "vm.device.disk_choices":
		out := map[string]any{"/dev/zvol/tank/spare": "tank/spare"}
		for _, z := range s.vmx.freeZvols {
			out[z] = strings.ReplaceAll(strings.TrimPrefix(z, "/dev/zvol/"), "+", " ")
		}
		for _, v := range s.vmx.vms { // zvols a VM uses are listed too (attachment vm.devices.query)
			for _, d := range v["devices"].([]any) {
				if a := d.(map[string]any)["attributes"].(map[string]any); a["dtype"] == "DISK" {
					if p, _ := a["path"].(string); p != "" {
						out[p] = strings.TrimPrefix(p, "/dev/zvol/")
					}
				}
			}
		}
		return out, nil, true
	case "vm.device.passthrough_device_choices":
		dev := func(class, desc string, group int, avail, critical bool, errText any) map[string]any {
			return map[string]any{"capability": map[string]any{"class": class, "product": "Example", "vendor": "Example Inc"},
				"controller_type": "VGA compatible controller", "iommu_group": map[string]any{"number": group, "addresses": []any{map[string]any{"domain": "0x0000", "bus": "0x01", "slot": "0x00", "function": "0x0"}, map[string]any{"domain": "0x0000", "bus": "0x01", "slot": "0x00", "function": "0x1"}}},
				"available": avail, "drivers": []any{}, "error": errText, "reset_mechanism_defined": true, "description": desc, "critical": critical, "device_path": "/sys/x"}
		}
		return map[string]any{
			"pci_0000_01_00_0": dev("Display controller", "Example GPU", 1, true, false, nil),
			"pci_0000_01_00_1": dev("Multimedia controller", "Example GPU audio", 1, true, false, nil),
			"pci_0000_00_1f_3": dev("Serial bus controller", "Host SATA controller", 2, false, false, "device is in use by the host driver ahci"),
			"pci_0000_00_00_0": dev("Bridge", "Host bridge", 3, true, true, nil),
			"pci_0000_00_08_0": dev("System peripheral", "Example peripheral", 4, true, false, nil),
		}, nil, true
	case "vm.device.usb_passthrough_choices":
		return map[string]any{
			"usb_1_2": map[string]any{"capability": map[string]any{"vendor": "Example", "product": "Stick", "vendor_id": "0x1234", "product_id": "0x5678", "bus": "1", "device": "2", "serial": DiskSerial}, "available": true, "error": nil},
			"usb_1_3": map[string]any{"capability": map[string]any{"vendor": "Example", "product": "Hub", "vendor_id": "0x1111", "product_id": "0x2222"}, "available": false, "error": "in use"},
		}, nil, true
	case "vm.device.iommu_enabled":
		return true, nil, true
	case "vm.cpu_model_choices":
		return map[string]any{"EPYC": "EPYC", "Skylake-Client": "Skylake-Client"}, nil, true
	case "vm.resolution_choices":
		return map[string]any{"1920x1080": "1920x1080", "1024x768": "1024x768"}, nil, true
	case "pool.dataset.query":
		out := []any{map[string]any{"id": "tank/spare", "volsize": map[string]any{"parsed": int64(5) << 30}}}
		for _, z := range s.vmx.freeZvols {
			out = append(out, map[string]any{"id": strings.ReplaceAll(strings.TrimPrefix(z, "/dev/zvol/"), "+", " "), "volsize": map[string]any{"parsed": int64(3) << 30}})
		}
		for _, v := range s.vmx.vms {
			for _, d := range v["devices"].([]any) {
				a := d.(map[string]any)["attributes"].(map[string]any)
				if p, _ := a["path"].(string); a["dtype"] == "DISK" && strings.HasPrefix(p, "/dev/zvol/") && !slices.Contains(s.vmx.freeZvols, p) {
					out = append(out, map[string]any{"id": strings.ReplaceAll(strings.TrimPrefix(p, "/dev/zvol/"), "+", " "), "volsize": map[string]any{"parsed": int64(10) << 30}})
				}
			}
		}
		return out, nil, true
	case "vm.start", "vm.poweroff", "vm.suspend", "vm.resume":
		s.recordWrite(method, params)
		v := s.vmByID(id)
		if v == nil {
			return fail(-32001, "[ENOENT] no such VM", "ENOENT")
		}
		st := s.vmState(v)
		switch method {
		case "vm.start":
			if s.vmx.startErr != "" {
				return fail(-32001, s.vmx.startErr, "ENOMEM")
			}
			if st != "STOPPED" {
				return fail(-32001, "[EFAULT] VM is not stopped", "EFAULT")
			}
			s.setState(v, "RUNNING")
		case "vm.poweroff":
			s.setState(v, "STOPPED")
		case "vm.suspend":
			s.setState(v, "SUSPENDED")
		case "vm.resume":
			s.setState(v, "RUNNING")
		}
		return direct(nil)
	case "vm.stop", "vm.restart", "vm.device.convert":
		if method == "vm.device.convert" && s.vmx.convertAs != 0 {
			s.recordWrite(method, params)
			return direct(s.vmx.convertAs)
		}
		jid := s.startJobLocked(method, params)
		if v := s.vmByID(id); v != nil && method != "vm.device.convert" {
			switch {
			case method == "vm.restart":
				s.setState(v, "RUNNING")
			case !s.vmx.ignoreStop:
				s.setState(v, "STOPPED")
			}
		}
		if s.dropWriteReply {
			return dropReply, nil, true
		}
		return jid, nil, true
	case "vm.create":
		s.recordWrite(method, params)
		var in map[string]any
		_ = json.Unmarshal(params[0], &in)
		for _, v := range s.vmx.vms {
			if v["name"] == in["name"] {
				return fail(-32001, "[EINVAL] vm_create.name: a VM with this name exists", "EINVAL")
			}
		}
		nid := int64(len(s.vmx.vms) + 1)
		vm := map[string]any{"id": nid, "description": "", "autostart": false, "vcpus": 1, "cores": 1, "threads": 1, "memory": 0, "min_memory": nil,
			"cpu_mode": "CUSTOM", "cpu_model": nil, "bootloader": "UEFI", "enable_secure_boot": false, "trusted_platform_module": false,
			"hyperv_enlightenments": false, "ensure_display_device": true, "time": "LOCAL", "shutdown_timeout": 90, "command_line_args": "",
			"status": map[string]any{"state": "STOPPED", "pid": nil, "domain_state": "SHUTOFF"}, "devices": []any{}}
		for k, x := range in {
			vm[k] = x
		}
		s.vmx.vms = append(s.vmx.vms, vm)
		return direct(map[string]any{"id": nid, "name": in["name"]})
	case "vm.update":
		s.recordWrite(method, params)
		v := s.vmByID(id)
		if v == nil {
			return fail(-32001, "[ENOENT] no such VM", "ENOENT")
		}
		if s.vmx.echoInput {
			return fail(-32001, echo(), "EINVAL")
		}
		var in map[string]any
		_ = json.Unmarshal(params[1], &in)
		for k, x := range in {
			v[k] = x
		}
		return direct(map[string]any{"id": id})
	case "vm.clone":
		s.recordWrite(method, params)
		v := s.vmByID(id)
		if v == nil {
			return fail(-32001, "[ENOENT] no such VM", "ENOENT")
		}
		var name string
		_ = json.Unmarshal(params[1], &name)
		b, _ := json.Marshal(v)
		var c map[string]any
		_ = json.Unmarshal(b, &c)
		nid := int64(len(s.vmx.vms) + 1)
		c["id"], c["name"] = nid, name
		s.vmx.vms = append(s.vmx.vms, c)
		c["id"] = nid
		s.setState(c, "STOPPED")
		for _, d := range c["devices"].([]any) {
			s.vmx.nextDevID++
			d.(map[string]any)["id"] = 1000 + s.vmx.nextDevID
			if a := d.(map[string]any)["attributes"].(map[string]any); a["dtype"] == "DISK" {
				a["path"] = "/dev/zvol/tank/" + name + "-disk"
			}
		}
		return direct(true)
	case "vm.delete":
		s.recordWrite(method, params)
		for i, v := range s.vmx.vms {
			if numEq(v["id"], id) {
				s.vmx.vms = append(s.vmx.vms[:i], s.vmx.vms[i+1:]...)
				return direct(true)
			}
		}
		return fail(-32001, "[ENOENT] no such VM", "ENOENT")
	case "vm.device.create":
		s.recordWrite(method, params)
		var in struct {
			VM         int64
			Order      int
			Attributes map[string]any
		}
		_ = json.Unmarshal(params[0], &in)
		s.vmx.devCreates++
		if s.vmx.echoInput || s.vmx.failDevAt > 0 && s.vmx.devCreates == s.vmx.failDevAt {
			return fail(-32001, echo(), "EINVAL")
		}
		v := s.vmByID(in.VM)
		if v == nil {
			return fail(-32001, "[ENOENT] no such VM", "ENOENT")
		}
		normAttrs(in.Attributes)
		s.vmx.nextDevID++
		did := 1000 + s.vmx.nextDevID
		v["devices"] = append(v["devices"].([]any), map[string]any{"id": did, "vm": in.VM, "order": in.Order, "attributes": in.Attributes})
		return direct(map[string]any{"id": did})
	case "vm.device.update":
		s.recordWrite(method, params)
		_, d := s.vmDevice(id)
		if d == nil {
			return fail(-32001, "[ENOENT] no such device", "ENOENT")
		}
		if s.vmx.echoInput {
			return fail(-32001, echo(), "EINVAL")
		}
		var in struct {
			Attributes map[string]any
			Order      *int
		}
		_ = json.Unmarshal(params[1], &in)
		a := d["attributes"].(map[string]any)
		normAttrs(in.Attributes)
		if a["dtype"] == "RAW" {
			// validate_model fills exists=false: an update that does not say
			// the file exists is refused. A size that differs truncates the file.
			if in.Attributes["exists"] != true {
				return fail(-32001, "[EINVAL] attributes.path: Path must not exist", "EINVAL")
			}
			if sz, ok := in.Attributes["size"].(float64); ok {
				a["size"] = int64(sz)
				s.vmx.truncations++
			}
		}
		for k, x := range in.Attributes {
			a[k] = x
		}
		if in.Order != nil {
			d["order"] = *in.Order
		}
		return direct(map[string]any{"id": id})
	case "vm.device.delete":
		s.recordWrite(method, params)
		v, d := s.vmDevice(id)
		if d == nil {
			return fail(-32001, "[ENOENT] no such device", "ENOENT")
		}
		if st := s.vmState(v); st == "RUNNING" || st == "SUSPENDED" {
			return fail(-32001, "[EINVAL] the VM is running", "EINVAL")
		}
		var keep []any
		for _, x := range v["devices"].([]any) {
			if !numEq(x.(map[string]any)["id"], id) {
				keep = append(keep, x)
			}
		}
		v["devices"] = keep
		return direct(true)
	}
	return nil, nil, false
}

// Truncations is how many RAW files a vm.device.update cut or extended.
func (s *Server) Truncations() int { s.mu.Lock(); defer s.mu.Unlock(); return s.vmx.truncations }
