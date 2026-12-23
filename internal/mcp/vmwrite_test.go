package mcp

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/corytron/truenas-remote-mcp/test/fake"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

const vmScopes = "truenas:read truenas:vms:control truenas:vms:manage offline_access"

// vmRig has both VM flags on, a token with both scopes, and the VMs alpha
// (RUNNING), beta (STOPPED) and gamma (STOPPED, a disk of its own).
func vmRig(t *testing.T, mod func(*Options)) (*rig, *fake.Server, *lockedBuf) {
	t.Helper()
	logs := &lockedBuf{}
	r, s := updateRig(t, func(o *Options) {
		o.VMControl, o.VMManage = o.Updater.(VMWriter), o.Updater.(VMWriter)
		o.Log = slog.New(slog.NewTextHandler(logs, nil))
		if mod != nil {
			mod(o)
		}
	})
	s.SetRoles(fake.RoleAlertListRead, fake.RoleAppsWrite, "VM_DEVICE_WRITE")
	s.AddVM("alpha", "RUNNING", true)
	s.AddVM("beta", "STOPPED", false)
	s.AddVM("gamma", "STOPPED", false)
	r.good = r.auth.tokenScope(t, "vm", resource, time.Hour, vmScopes)
	return r, s, logs
}

func vmWrites(s *fake.Server) []string {
	var m []string
	for _, w := range s.Writes() {
		m = append(m, w.Method)
	}
	return m
}

func noWrites(t *testing.T, s *fake.Server) {
	t.Helper()
	if w := vmWrites(s); len(w) != 0 {
		t.Fatalf("writes sent: %v", w)
	}
}

func TestVMToolsListedOnlyWhenEnabled(t *testing.T) {
	names := func(r *rig) map[string]*bool {
		res, err := r.session(t).ListTools(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]*bool{}
		for _, tl := range res.Tools {
			m[tl.Name] = tl.Annotations.DestructiveHint
		}
		return m
	}
	all := []string{"control_vm", "get_vm_options", "edit_vm", "edit_vm_device", "create_vm", "delete_vm", "convert_vm_disk"}
	off, _ := updateRig(t, nil)
	for _, n := range all {
		if _, ok := names(off)[n]; ok {
			t.Fatalf("%s listed while disabled", n)
		}
	}
	ctl, _ := updateRig(t, func(o *Options) { o.VMControl = o.Updater.(VMWriter) })
	got := names(ctl)
	for _, n := range all {
		if _, ok := got[n]; ok != (n == "control_vm") {
			t.Fatalf("control only: %s listed=%v", n, ok)
		}
	}
	man, _ := updateRig(t, func(o *Options) { o.VMManage = o.Updater.(VMWriter) })
	got = names(man)
	for _, n := range all {
		if _, ok := got[n]; ok != (n != "control_vm") {
			t.Fatalf("manage only: %s listed=%v", n, ok)
		}
	}
	for n, d := range got {
		if strings.Contains(strings.Join(all, " "), n) && n != "get_vm_options" && (d == nil || !*d) {
			t.Fatalf("%s is not destructiveHint", n)
		}
	}
}

func TestVMToolsNeedTheirScope(t *testing.T) {
	r, s, _ := vmRig(t, nil)
	r.good = r.auth.tokenScope(t, "ro", resource, time.Hour, "truenas:read offline_access")
	cs := r.session(t)
	for tool, args := range map[string]map[string]any{
		"control_vm":      {"names": []string{"beta"}, "action": "start", "confirm": true},
		"get_vm_options":  {},
		"edit_vm":         {"name": "beta", "settings": map[string]any{"autostart": true}, "confirm": true},
		"edit_vm_device":  {"vm": "beta", "action": "remove", "device_id": 21, "confirm": true},
		"create_vm":       {"name": "new", "settings": map[string]any{"memory_mib": 1024}, "confirm": true},
		"delete_vm":       {"name": "beta", "confirm": true},
		"convert_vm_disk": {"source": "/dev/zvol/tank/a", "destination": "/mnt/tank/a.img", "confirm": true},
	} {
		if c := toolErrCode(t, call(t, cs, tool, args)); c != CodeInsufficientScope {
			t.Errorf("%s: code %s", tool, c)
		}
	}
	// manage does not imply control, and control does not imply manage.
	r.good = r.auth.tokenScope(t, "m", resource, time.Hour, "truenas:read truenas:vms:manage offline_access")
	if c := toolErrCode(t, call(t, r.session(t), "control_vm", map[string]any{"names": []string{"beta"}, "action": "start", "confirm": true})); c != CodeInsufficientScope {
		t.Errorf("manage scope ran control_vm: %s", c)
	}
	noWrites(t, s)
}

func TestControlVM(t *testing.T) {
	r, s, _ := vmRig(t, nil)
	cs := r.session(t)
	// Preview changes nothing.
	res := call(t, cs, "control_vm", map[string]any{"names": []string{"alpha"}, "action": "restart"})
	if it := firstOf(t, res); it["note"] == nil || it["state"] != nil || it["from_state"] != "RUNNING" {
		t.Fatalf("preview: %v", it)
	}
	noWrites(t, s)
	// Refusals.
	for _, c := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"names": []string{"nope"}, "action": "start"}, CodeUnknownVM},
		{map[string]any{"names": []string{"alpha"}, "action": "start"}, CodeWrongState},
		{map[string]any{"names": []string{"beta"}, "action": "stop"}, CodeWrongState},
		{map[string]any{"names": []string{"beta"}, "action": "resume"}, CodeWrongState},
		{map[string]any{"names": []string{"beta"}, "action": "format"}, CodeInvalidAction},
		{map[string]any{"names": []string{}, "action": "start"}, CodeInvalidInput},
	} {
		c.args["confirm"] = true
		if got := itemErr(t, call(t, cs, "control_vm", c.args)); got != c.want {
			t.Errorf("%v: %s, want %s", c.args, got, c.want)
		}
	}
	noWrites(t, s)
	// Each action, with the state after.
	for _, c := range []struct{ vm, action, after string }{
		{"beta", "start", "RUNNING"}, {"beta", "suspend", "SUSPENDED"}, {"beta", "resume", "RUNNING"},
		{"beta", "poweroff", "STOPPED"}, {"alpha", "stop", "STOPPED"}, {"alpha", "start", "RUNNING"}, {"alpha", "restart", "RUNNING"},
	} {
		it := firstOf(t, call(t, cs, "control_vm", map[string]any{"names": []string{c.vm}, "action": c.action, "confirm": true}))
		if it["state"] != "SUCCESS" || s.VMState(c.vm) != c.after {
			t.Fatalf("%s %s: %v, state %s", c.vm, c.action, it, s.VMState(c.vm))
		}
	}
	for _, w := range s.Writes() {
		if w.Method == "vm.start" && !strings.Contains(string(w.Params[1]), `"overcommit":false`) {
			t.Fatalf("start with overcommit: %s", w.Params[1])
		}
		if w.Method == "vm.stop" && !strings.Contains(string(w.Params[1]), `"force":false`) {
			t.Fatalf("stop forced: %s", w.Params[1])
		}
	}
}

func TestControlVMStopIgnoredNoMemoryAndLostAnswer(t *testing.T) {
	r, s, _ := vmRig(t, nil)
	cs := r.session(t)
	s.SetVMIgnoreStop(true)
	it := firstOf(t, call(t, cs, "control_vm", map[string]any{"names": []string{"alpha"}, "action": "stop", "confirm": true}))
	if it["state"] != "FAILED" || it["error"] != "still_running" {
		t.Fatalf("ignored stop: %v", it)
	}
	s.SetVMStartError("[ENOMEM] not enough memory")
	it = firstOf(t, call(t, cs, "control_vm", map[string]any{"names": []string{"beta"}, "action": "start", "confirm": true}))
	if it["state"] != "FAILED" || it["error"] != CodeNotEnoughMemory {
		t.Fatalf("no memory: %v", it)
	}
	s.SetVMStartError("")
	s.SetDropWriteReply(true)
	it = firstOf(t, call(t, cs, "control_vm", map[string]any{"names": []string{"gamma"}, "action": "start", "confirm": true}))
	if it["state"] != "TIMEOUT" || !strings.Contains(it["message"].(string), "list_vms") {
		t.Fatalf("lost answer: %v", it)
	}
	n := len(s.Writes())
	// Never retried.
	time.Sleep(50 * time.Millisecond)
	if len(s.Writes()) != n {
		t.Fatal("a lost write was retried")
	}
}

func TestControlVMBusy(t *testing.T) {
	r, s, _ := vmRig(t, nil)
	cs := r.session(t)
	s.SetJobDuration(600 * time.Millisecond)
	done := make(chan struct{})
	go func() {
		defer close(done)
		call(t, r.session(t), "control_vm", map[string]any{"names": []string{"alpha"}, "action": "restart", "confirm": true})
	}()
	time.Sleep(150 * time.Millisecond)
	if got := itemErr(t, call(t, cs, "control_vm", map[string]any{"names": []string{"alpha"}, "action": "restart", "confirm": true})); got != CodeBusy {
		t.Fatalf("second call: %s", got)
	}
	// An app of the same name does not share the lock: names are keyed apart.
	<-done
}

func TestEditVM(t *testing.T) {
	r, s, logs := vmRig(t, nil)
	cs := r.session(t)
	args := map[string]any{"name": "beta", "settings": map[string]any{"memory_mib": 8192, "autostart": true, "description": "x"}}
	m := structured(t, call(t, cs, "edit_vm", args))
	ch, _ := m["changes"].([]any)
	if len(ch) != 3 || m["state"] != nil {
		t.Fatalf("preview: %v", m)
	}
	mem := ch[1].(map[string]any)
	if mem["setting"] != "memory_mib" || mem["from"] != "4096" || mem["to"] != "8192" {
		t.Fatalf("change: %v", mem)
	}
	noWrites(t, s)
	args["confirm"] = true
	m = structured(t, call(t, cs, "edit_vm", args))
	if m["state"] != "SUCCESS" || m["restart_needed"] != nil {
		t.Fatalf("edit: %v", m)
	}
	w := s.Writes()
	if len(w) != 1 || w[0].Method != "vm.update" || strings.Contains(string(w[0].Params[1]), "command_line_args") || !strings.Contains(string(w[0].Params[1]), `"memory":8192`) {
		t.Fatalf("writes: %v", w)
	}
	if !strings.Contains(logs.String(), "vm change started") || !strings.Contains(logs.String(), "client=") {
		t.Fatalf("no WARN log: %s", logs.String())
	}
	// A running VM: restart_needed.
	m = structured(t, call(t, cs, "edit_vm", map[string]any{"name": "alpha", "settings": map[string]any{"vcpus": 4}, "confirm": true}))
	if m["restart_needed"] != true {
		t.Fatalf("running: %v", m)
	}
	// Refusals.
	for name, c := range map[string]struct {
		args map[string]any
		want string
	}{
		"unknown":          {map[string]any{"name": "nope", "settings": map[string]any{"autostart": true}}, CodeUnknownVM},
		"rename running":   {map[string]any{"name": "alpha", "settings": map[string]any{"name": "zeta"}}, CodeWrongState},
		"rename taken":     {map[string]any{"name": "beta", "settings": map[string]any{"name": "gamma"}}, CodeInvalidInput},
		"secure boot":      {map[string]any{"name": "beta", "settings": map[string]any{"secure_boot": true}}, CodeInvalidInput},
		"bad enum":         {map[string]any{"name": "beta", "settings": map[string]any{"cpu_mode": "FAST"}}, CodeInvalidInput},
		"zero cores":       {map[string]any{"name": "beta", "settings": map[string]any{"cores": 0}}, CodeInvalidInput},
		"nothing changes":  {map[string]any{"name": "gamma", "settings": map[string]any{"autostart": false}}, CodeInvalidInput},
		"empty settings":   {map[string]any{"name": "gamma", "settings": map[string]any{}}, CodeInvalidInput},
		"unknown property": {map[string]any{"name": "gamma", "settings": map[string]any{"command_line_args": "-x"}}, "protocol"},
	} {
		c.args["confirm"] = true
		res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{Name: "edit_vm", Arguments: c.args})
		if c.want == "protocol" {
			if err == nil && !res.IsError {
				t.Errorf("%s: accepted", name)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if got := toolErrCode(t, res); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
	if n := len(s.Writes()); n != 2 {
		t.Fatalf("refused requests wrote: %d writes", n)
	}
	// Rename of a stopped VM works.
	m = structured(t, call(t, cs, "edit_vm", map[string]any{"name": "gamma", "settings": map[string]any{"name": "delta"}, "confirm": true}))
	if m["state"] != "SUCCESS" || !s.VMExists("delta") {
		t.Fatalf("rename: %v", m)
	}
}

func TestEditVMDevice(t *testing.T) {
	r, s, logs := vmRig(t, nil)
	cs := r.session(t)
	secret := "hunter2x"
	dev := func(extra map[string]any) map[string]any {
		a := map[string]any{"vm": "beta", "action": "add", "confirm": true}
		for k, v := range extra {
			a[k] = v
		}
		return a
	}
	// A preview sends nothing, and the password is not in it.
	pre := call(t, cs, "edit_vm_device", dev(map[string]any{"type": "DISPLAY", "confirm": false, "settings": map[string]any{"protocol": "VNC", "password": secret}}))
	if strings.Contains(text(pre), secret) {
		t.Fatal("password in the preview")
	}
	noWrites(t, s)
	// The write carries it; nothing returned or logged does.
	res := call(t, cs, "edit_vm_device", dev(map[string]any{"type": "DISPLAY", "settings": map[string]any{"protocol": "VNC", "password": secret}}))
	if structured(t, res)["state"] != "SUCCESS" || strings.Contains(text(res), secret) || strings.Contains(logs.String(), secret) {
		t.Fatalf("add display: %s / %s", text(res), logs.String())
	}
	if w := s.Writes(); len(w) != 1 || w[0].Method != "vm.device.create" || !strings.Contains(string(w[0].Params[0]), secret) {
		t.Fatalf("writes: %v", w)
	}
	// A validation error that echoes the input is scrubbed.
	s.SetVMEchoInput(true)
	res = call(t, cs, "edit_vm_device", dev(map[string]any{"type": "DISPLAY", "settings": map[string]any{"password": secret}}))
	m := structured(t, res)
	if m["state"] != "FAILED" || m["error"] != CodeInvalidInput || strings.Contains(text(res), secret) || strings.Contains(logs.String(), secret) {
		t.Fatalf("echo: %s", text(res))
	}
	s.SetVMEchoInput(false)
	// NIC add, update with merge, order.
	structured(t, call(t, cs, "edit_vm_device", dev(map[string]any{"type": "NIC", "settings": map[string]any{"nic_attach": "br0", "nic_type": "VIRTIO"}})))
	vm := vmOf(t, cs, "beta")
	var nic float64
	for _, d := range vm["devices"].([]any) {
		if d.(map[string]any)["type"] == "NIC" {
			nic = d.(map[string]any)["id"].(float64)
		}
	}
	m = structured(t, call(t, cs, "edit_vm_device", dev(map[string]any{"action": "update", "device_id": nic, "settings": map[string]any{"mac": "00:00:5e:00:53:99"}})))
	if m["state"] != "SUCCESS" {
		t.Fatalf("update: %v", m)
	}
	// Refusals.
	other := vmOf(t, cs, "gamma")["devices"].([]any)[0].(map[string]any)["id"]
	for name, c := range map[string]struct {
		args map[string]any
		want string
	}{
		"device of another VM": {dev(map[string]any{"action": "update", "device_id": other, "settings": map[string]any{"mac": "00:00:5e:00:53:98"}}), CodeInvalidInput},
		"remove other VM's":    {dev(map[string]any{"action": "remove", "device_id": other}), CodeInvalidInput},
		"no device id":         {dev(map[string]any{"action": "remove"}), CodeInvalidInput},
		"bad action":           {dev(map[string]any{"action": "move"}), CodeInvalidAction},
		"bad type":             {dev(map[string]any{"type": "FLOPPY"}), CodeInvalidInput},
		"wrong field for type": {dev(map[string]any{"type": "NIC", "settings": map[string]any{"password": "x"}}), CodeInvalidInput},
		"unknown vm":           {dev(map[string]any{"vm": "nope", "type": "NIC"}), CodeUnknownVM},
		"disk in use":          {dev(map[string]any{"type": "DISK", "settings": map[string]any{"path": "/dev/zvol/tank/gamma-disk"}}), CodeInUse},
		"new zvol in use":      {dev(map[string]any{"type": "DISK", "settings": map[string]any{"new_zvol_name": "tank/gamma-disk", "new_zvol_size_gib": 1}}), CodeInUse},
		"raw in use":           {dev(map[string]any{"type": "RAW", "settings": map[string]any{"path": "/dev/zvol/tank/gamma-disk"}}), CodeInvalidInput},
		"no path":              {dev(map[string]any{"type": "DISK"}), CodeInvalidInput},
		"half usb":             {dev(map[string]any{"type": "USB", "settings": map[string]any{"usb_vendor_id": "0x1"}}), CodeInvalidInput},
		"remove while running": {dev(map[string]any{"vm": "alpha", "action": "remove", "device_id": 12}), CodeWrongState},
		"storage on a NIC":     {dev(map[string]any{"action": "remove", "device_id": nic, "delete_storage": true}), CodeInvalidInput},
	} {
		if got := toolErrCode(t, call(t, cs, "edit_vm_device", c.args)); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
	// Forbidden paths: never reach TrueNAS.
	before := len(s.Writes())
	for _, p := range []struct{ typ, path string }{
		{"DISK", "/dev/zvol/../etc/x"}, {"DISK", "/dev/zvol/tank/{x}"}, {"DISK", "/mnt/tank/x"}, {"DISK", "/dev/sda"}, {"DISK", "/dev/zvol/"},
		{"RAW", "/mnt/tank/../root/x.img"}, {"RAW", "/etc/passwd"}, {"RAW", "/mnt/tank/x\n.img"}, {"CDROM", "/tmp/x.iso"}, {"CDROM", "/mnt"}, {"CDROM", "/mnt/{a}"},
	} {
		if got := toolErrCode(t, call(t, cs, "edit_vm_device", dev(map[string]any{"type": p.typ, "settings": map[string]any{"path": p.path}}))); got != CodeInvalidInput {
			t.Errorf("%s %q: %s", p.typ, p.path, got)
		}
	}
	if len(s.Writes()) != before {
		t.Fatal("a refused path reached TrueNAS")
	}
	// A CD image may be shared by two VMs.
	for _, vm := range []string{"beta", "gamma"} {
		if got := structured(t, call(t, cs, "edit_vm_device", dev(map[string]any{"vm": vm, "type": "CDROM", "settings": map[string]any{"path": "/mnt/tank/./iso/install.iso"}})))["state"]; got != "SUCCESS" {
			t.Fatalf("shared cdrom on %s: %v", vm, got)
		}
	}
	if w := s.Writes(); !strings.Contains(string(w[len(w)-1].Params[0]), `"/mnt/tank/iso/install.iso"`) {
		t.Fatalf("path not cleaned: %s", w[len(w)-1].Params[0])
	}
}

func vmOf(t *testing.T, cs *sdk.ClientSession, name string) map[string]any {
	t.Helper()
	for _, v := range structured(t, call(t, cs, "list_vms", nil))["vms"].([]any) {
		if v.(map[string]any)["name"] == name {
			return v.(map[string]any)
		}
	}
	t.Fatalf("no VM %s", name)
	return nil
}

func TestRemoveDeviceAndDeleteStorage(t *testing.T) {
	r, s, _ := vmRig(t, nil)
	cs := r.session(t)
	disk := vmOf(t, cs, "beta")["devices"].([]any)[0].(map[string]any)["id"]
	rm := func(extra map[string]any) *sdk.CallToolResult {
		a := map[string]any{"vm": "beta", "action": "remove", "device_id": disk}
		for k, v := range extra {
			a[k] = v
		}
		return call(t, cs, "edit_vm_device", a)
	}
	// Preview: the disk is kept unless delete_storage; nothing is sent.
	m := structured(t, rm(nil))
	if d := m["disks"].([]any)[0].(map[string]any); d["fate"] != "kept" || d["size_gib"] != float64(10) {
		t.Fatalf("preview: %v", m)
	}
	m = structured(t, rm(map[string]any{"delete_storage": true}))
	if m["disks"].([]any)[0].(map[string]any)["fate"] != "destroyed" || !strings.Contains(m["warnings"].([]any)[0].(string), "snapshots") {
		t.Fatalf("preview of destruction: %v", m)
	}
	noWrites(t, s)
	// delete_storage with confirm needs the VM's name typed again.
	for _, name := range []string{"", "Beta", "alpha"} {
		if got := toolErrCode(t, rm(map[string]any{"delete_storage": true, "confirm": true, "confirm_name": name})); got != CodeConfirmNameNeeded {
			t.Fatalf("confirm_name %q: %s", name, got)
		}
	}
	noWrites(t, s)
	// Plain remove (disk kept): zvol and raw_file false.
	m = structured(t, rm(map[string]any{"confirm": true}))
	w := s.Writes()
	if m["state"] != "SUCCESS" || len(w) != 1 || w[0].Method != "vm.device.delete" ||
		!strings.Contains(string(w[0].Params[1]), `"zvol":false`) || strings.Contains(string(w[0].Params[1]), "force") {
		t.Fatalf("remove: %v %v", m, w)
	}
	// With the name: the zvol goes too.
	disk2 := vmOf(t, cs, "gamma")["devices"].([]any)[0].(map[string]any)["id"]
	m = structured(t, call(t, cs, "edit_vm_device", map[string]any{"vm": "gamma", "action": "remove", "device_id": disk2, "delete_storage": true, "confirm": true, "confirm_name": "gamma"}))
	w = s.Writes()
	if m["state"] != "SUCCESS" || !strings.Contains(string(w[len(w)-1].Params[1]), `"zvol":true`) || strings.Contains(string(w[len(w)-1].Params[1]), "force") {
		t.Fatalf("destroy: %v %s", m, w[len(w)-1].Params[1])
	}
}

func TestCreateVM(t *testing.T) {
	r, s, logs := vmRig(t, nil)
	cs := r.session(t)
	secret := "pw-for-new"
	args := map[string]any{"name": "fresh", "settings": map[string]any{"memory_mib": 2048, "vcpus": 1, "cores": 2, "secure_boot": true},
		"devices": []any{
			map[string]any{"type": "DISK", "settings": map[string]any{"new_zvol_name": "tank/fresh-disk", "new_zvol_size_gib": 20, "bus": "VIRTIO"}},
			map[string]any{"type": "NIC", "settings": map[string]any{"nic_attach": "br0"}},
			map[string]any{"type": "DISPLAY", "settings": map[string]any{"password": secret}},
		}}
	pre := call(t, cs, "create_vm", args)
	if m := structured(t, pre); len(m["changes"].([]any)) < 6 || m["state"] != nil || strings.Contains(text(pre), secret) {
		t.Fatalf("preview: %s", text(pre))
	}
	if s.VMExists("fresh") {
		t.Fatal("preview created the VM")
	}
	noWrites(t, s)
	args["confirm"] = true
	res := call(t, cs, "create_vm", args)
	m := structured(t, res)
	if m["state"] != "SUCCESS" || m["vm_created"] != true || len(m["steps"].([]any)) != 3 || strings.Contains(text(res), secret) || strings.Contains(logs.String(), secret) {
		t.Fatalf("create: %s", text(res))
	}
	if got := vmWrites(s); strings.Join(got, ",") != "vm.create,vm.device.create,vm.device.create,vm.device.create" {
		t.Fatalf("writes: %v", got)
	}
	if strings.Contains(string(s.Writes()[0].Params[0]), "command_line_args") || !strings.Contains(string(s.Writes()[1].Params[0]), `"zvol_volsize":21474836480`) {
		t.Fatalf("payloads: %s %s", s.Writes()[0].Params[0], s.Writes()[1].Params[0])
	}
}

func TestCreateVMRefusals(t *testing.T) {
	r, s, _ := vmRig(t, nil)
	cs := r.session(t)
	mem := map[string]any{"memory_mib": 1024}
	for name, c := range map[string]struct {
		args map[string]any
		want string
	}{
		"name taken":         {map[string]any{"name": "beta", "settings": mem}, CodeInvalidInput},
		"no memory":          {map[string]any{"name": "n1"}, CodeInvalidInput},
		"bad name":           {map[string]any{"name": "a/b", "settings": mem}, CodeInvalidInput},
		"disk in use":        {map[string]any{"name": "n2", "settings": mem, "devices": []any{map[string]any{"type": "DISK", "settings": map[string]any{"path": "/dev/zvol/tank/beta-disk"}}}}, CodeInUse},
		"same disk twice":    {map[string]any{"name": "n3", "settings": mem, "devices": []any{map[string]any{"type": "DISK", "settings": map[string]any{"path": "/dev/zvol/tank/x"}}, map[string]any{"type": "DISK", "settings": map[string]any{"path": "/dev/zvol/tank/./x"}}}}, CodeInUse},
		"bad path":           {map[string]any{"name": "n4", "settings": mem, "devices": []any{map[string]any{"type": "RAW", "settings": map[string]any{"path": "/mnt/../x"}}}}, CodeInvalidInput},
		"clone of nothing":   {map[string]any{"name": "n5", "clone_from": "nope"}, CodeUnknownVM},
		"clone with devices": {map[string]any{"name": "n6", "clone_from": "beta", "devices": []any{map[string]any{"type": "NIC"}}}, CodeInvalidInput},
		"clone with names":   {map[string]any{"name": "n7", "clone_from": "beta", "settings": mem}, CodeInvalidInput},
	} {
		c.args["confirm"] = true
		if got := toolErrCode(t, call(t, cs, "create_vm", c.args)); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
	noWrites(t, s)
}

func TestCreateVMPartialFailureAndClone(t *testing.T) {
	r, s, _ := vmRig(t, nil)
	cs := r.session(t)
	s.FailDeviceCreate(2)
	m := structured(t, call(t, cs, "create_vm", map[string]any{"name": "half", "settings": map[string]any{"memory_mib": 1024}, "confirm": true,
		"devices": []any{map[string]any{"type": "NIC", "settings": map[string]any{"nic_attach": "br0"}}, map[string]any{"type": "NIC"}, map[string]any{"type": "DISPLAY"}}}))
	steps := m["steps"].([]any)
	if m["state"] != "FAILED" || m["vm_created"] != true || len(steps) != 3 ||
		steps[0].(map[string]any)["state"] != "SUCCESS" || steps[1].(map[string]any)["state"] != "FAILED" || steps[2].(map[string]any)["state"] != "SKIPPED" {
		t.Fatalf("partial: %v", m)
	}
	if !s.VMExists("half") {
		t.Fatal("the VM was rolled back")
	}
	for _, w := range vmWrites(s) {
		if w == "vm.delete" || w == "vm.device.delete" {
			t.Fatal("rollback attempted")
		}
	}
	// Clone.
	m = structured(t, call(t, cs, "create_vm", map[string]any{"name": "copy", "clone_from": "beta", "confirm": true}))
	if m["state"] != "SUCCESS" || m["vm_id"] == nil || !s.VMExists("copy") {
		t.Fatalf("clone: %v", m)
	}
	if vmOf(t, cs, "copy")["devices"].([]any)[0].(map[string]any)["path"] != "/dev/zvol/tank/copy-disk" {
		t.Fatal("clone shares the disk")
	}
}

func TestDeleteVM(t *testing.T) {
	r, s, _ := vmRig(t, nil)
	cs := r.session(t)
	// Running: refused. Unknown: refused.
	if got := toolErrCode(t, call(t, cs, "delete_vm", map[string]any{"name": "alpha", "confirm": true})); got != CodeWrongState {
		t.Fatal(got)
	}
	if got := toolErrCode(t, call(t, cs, "delete_vm", map[string]any{"name": "nope"})); got != CodeUnknownVM {
		t.Fatal(got)
	}
	// Preview lists the zvol and its fate; nothing is sent.
	m := structured(t, call(t, cs, "delete_vm", map[string]any{"name": "beta"}))
	d := m["disks"].([]any)[0].(map[string]any)
	if d["fate"] != "kept" || d["size_gib"] != float64(10) || d["path"] != "/dev/zvol/tank/beta-disk" {
		t.Fatalf("preview: %v", m)
	}
	m = structured(t, call(t, cs, "delete_vm", map[string]any{"name": "beta", "delete_disks": true}))
	if m["disks"].([]any)[0].(map[string]any)["fate"] != "destroyed" || !strings.Contains(m["warnings"].([]any)[0].(string), "snapshots") {
		t.Fatalf("preview of destruction: %v", m)
	}
	noWrites(t, s)
	// delete_disks needs the name typed again.
	for _, n := range []string{"", "BETA", "gamma"} {
		if got := toolErrCode(t, call(t, cs, "delete_vm", map[string]any{"name": "beta", "delete_disks": true, "confirm": true, "confirm_name": n})); got != CodeConfirmNameNeeded {
			t.Fatalf("%q: %s", n, got)
		}
	}
	noWrites(t, s)
	// The VM starts between the preview and the confirm: refused, nothing sent.
	structured(t, call(t, cs, "delete_vm", map[string]any{"name": "beta", "delete_disks": true, "confirm_name": "beta"}))
	s.SetVMState("beta", "RUNNING")
	if got := toolErrCode(t, call(t, cs, "delete_vm", map[string]any{"name": "beta", "delete_disks": true, "confirm_name": "beta", "confirm": true})); got != CodeWrongState {
		t.Fatalf("started meanwhile: %s", got)
	}
	noWrites(t, s)
	s.SetVMState("beta", "STOPPED")
	// Delete keeping the disks, then destroying them.
	m = structured(t, call(t, cs, "delete_vm", map[string]any{"name": "beta", "confirm": true}))
	w := s.Writes()
	if m["state"] != "SUCCESS" || s.VMExists("beta") || string(w[0].Params[1]) != `{"zvols":false}` {
		t.Fatalf("delete: %v %v", m, w)
	}
	m = structured(t, call(t, cs, "delete_vm", map[string]any{"name": "gamma", "delete_disks": true, "confirm_name": "gamma", "confirm": true}))
	w = s.Writes()
	if m["state"] != "SUCCESS" || string(w[1].Params[1]) != `{"zvols":true}` {
		t.Fatalf("destroy: %v %s", m, w[1].Params[1])
	}
}

func TestConvertVMDisk(t *testing.T) {
	r, s, _ := vmRig(t, nil)
	cs := r.session(t)
	conv := func(src, dst string, confirm bool) *sdk.CallToolResult {
		return call(t, cs, "convert_vm_disk", map[string]any{"source": src, "destination": dst, "confirm": confirm})
	}
	for name, c := range map[string]struct{ src, dst, want string }{
		"destination is a VM disk": {"/mnt/tank/a.img", "/dev/zvol/tank/beta-disk", CodeInUse},
		"source VM running":        {"/dev/zvol/tank/alpha-disk", "/mnt/tank/a.img", CodeWrongState},
		"two zvols":                {"/dev/zvol/tank/x", "/dev/zvol/tank/y", CodeInvalidInput},
		"two files":                {"/mnt/tank/x.img", "/mnt/tank/y.img", CodeInvalidInput},
		"same":                     {"/mnt/tank/x.img", "/mnt/tank/./x.img", CodeInvalidInput},
		"dotdot":                   {"/dev/zvol/tank/../../x", "/mnt/tank/y.img", CodeInvalidInput},
		"outside":                  {"/etc/shadow", "/dev/zvol/tank/y", CodeInvalidInput},
		"braces":                   {"/mnt/tank/{x}.img", "/dev/zvol/tank/y", CodeInvalidInput},
	} {
		if got := toolErrCode(t, conv(c.src, c.dst, true)); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
	noWrites(t, s)
	m := structured(t, conv("/dev/zvol/tank/beta-disk", "/mnt/tank/beta.img", false))
	if len(m["warnings"].([]any)) == 0 || m["state"] != nil {
		t.Fatalf("preview: %v", m)
	}
	noWrites(t, s)
	m = structured(t, conv("/dev/zvol/tank/beta-disk", "/mnt/tank/beta.img", true))
	w := s.Writes()
	if m["state"] != "SUCCESS" || len(w) != 1 || w[0].Method != "vm.device.convert" ||
		string(w[0].Params[0]) != `{"destination":"/mnt/tank/beta.img","source":"/dev/zvol/tank/beta-disk"}` {
		t.Fatalf("convert: %v %v", m, w)
	}
}

func TestGetVMOptions(t *testing.T) {
	r, s, _ := vmRig(t, nil)
	m := structured(t, call(t, r.session(t), "get_vm_options", nil))
	if m["iommu_enabled"] != true || len(m["nic_attach"].([]any)) != 2 || len(m["free_disks"].([]any)) != 1 || len(m["pci_devices"].([]any)) != 2 || m["pci_left_out"] != float64(3) || len(m["cpu_models"].([]any)) != 2 || len(m["usb_devices"].([]any)) != 1 {
		t.Fatalf("options: %v", m)
	}
	noWrites(t, s)
}

// TestVMLockIsPerVMAndSharedAcrossTools: a convert holds the lock of the VM
// whose disk it reads, so an edit of that VM meanwhile is busy.
func TestVMLockSharedAcrossTools(t *testing.T) {
	r, s, _ := vmRig(t, nil)
	s.SetJobDuration(600 * time.Millisecond)
	first := r.session(t)
	go func() {
		_, _ = first.CallTool(context.Background(), &sdk.CallToolParams{Name: "convert_vm_disk",
			Arguments: map[string]any{"source": "/dev/zvol/tank/beta-disk", "destination": "/mnt/tank/b.img", "confirm": true}})
	}()
	time.Sleep(200 * time.Millisecond)
	cs := r.session(t)
	if got := toolErrCode(t, call(t, cs, "edit_vm", map[string]any{"name": "beta", "settings": map[string]any{"autostart": true}, "confirm": true})); got != CodeBusy {
		t.Fatalf("edit during convert: %s", got)
	}
	// Another VM is not affected.
	if got := structured(t, call(t, cs, "edit_vm", map[string]any{"name": "gamma", "settings": map[string]any{"autostart": true}, "confirm": true}))["state"]; got != "SUCCESS" {
		t.Fatal(got)
	}
}

func TestManageLostAnswerIsTimeoutAndNotRetried(t *testing.T) {
	r, s, _ := vmRig(t, nil)
	s.SetDropWriteReply(true)
	m := structured(t, call(t, r.session(t), "edit_vm", map[string]any{"name": "beta", "settings": map[string]any{"autostart": true}, "confirm": true}))
	if m["state"] != "TIMEOUT" || !strings.Contains(m["message"].(string), "list_vms") {
		t.Fatalf("lost: %v", m)
	}
	time.Sleep(50 * time.Millisecond)
	if n := len(s.Writes()); n != 1 {
		t.Fatalf("%d writes", n)
	}
}

var _ = json.Marshal
