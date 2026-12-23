package mcp

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

func addDev(t *testing.T, cs *sdk.ClientSession, vm, typ string, settings map[string]any, confirm bool) *sdk.CallToolResult {
	t.Helper()
	return call(t, cs, "edit_vm_device", map[string]any{"vm": vm, "action": "add", "type": typ, "settings": settings, "confirm": confirm})
}

// B1: "tank/my disk" is stored as .../my+disk; both spellings are one zvol.
func TestZvolSpellingsAreOneZvol(t *testing.T) {
	r, s, _ := vmRig(t, nil)
	cs := r.session(t)
	s.AddFreeZvol("tank/my disk")
	if got := structured(t, addDev(t, cs, "gamma", "DISK", map[string]any{"path": "/dev/zvol/tank/my disk"}, true))["state"]; got != "SUCCESS" {
		t.Fatal(got)
	}
	for _, p := range []string{"/dev/zvol/tank/my disk", "/dev/zvol/tank/my+disk", "/dev/zvol/tank//my disk/"} {
		if got := toolErrCode(t, addDev(t, cs, "beta", "DISK", map[string]any{"path": p}, true)); got != CodeInUse {
			t.Errorf("add %q: %s", p, got)
		}
	}
	// A convert destination or source spelled with a space is the same zvol.
	if got := toolErrCode(t, call(t, cs, "convert_vm_disk", map[string]any{"source": "/mnt/tank/a.img", "destination": "/dev/zvol/tank/my disk", "confirm": true})); got != CodeInUse {
		t.Errorf("convert destination: %s", got)
	}
	s.SetVMState("gamma", "SUSPENDED")
	if got := toolErrCode(t, call(t, cs, "convert_vm_disk", map[string]any{"source": "/dev/zvol/tank/my disk", "destination": "/mnt/tank/a.img", "confirm": true})); got != CodeWrongState {
		t.Errorf("convert source of a suspended VM: %s", got)
	}
	// The size lookup finds it (the dataset name has the space).
	s.SetVMState("gamma", "STOPPED")
	m := structured(t, call(t, cs, "delete_vm", map[string]any{"name": "gamma"}))
	found := false
	for _, d := range m["disks"].([]any) {
		if d.(map[string]any)["path"] == "/dev/zvol/tank/my+disk" && d.(map[string]any)["size_gib"] == float64(3) {
			found = true
		}
	}
	if !found {
		t.Fatalf("no size for the spaced zvol: %v", m["disks"])
	}
}

// B2: RAW size is bytes in TrueNAS; an update must say exists:true and never resize.
func TestRawSizeAndExists(t *testing.T) {
	r, s, _ := vmRig(t, nil)
	cs := r.session(t)
	pre := structured(t, addDev(t, cs, "beta", "RAW", map[string]any{"path": "/mnt/tank/new.img", "size_gib": 20}, false))
	if !strings.Contains(changeText(pre), "creates a new file of 20 GiB") {
		t.Fatalf("preview: %v", pre)
	}
	if got := structured(t, addDev(t, cs, "beta", "RAW", map[string]any{"path": "/mnt/tank/new.img", "size_gib": 20}, true))["state"]; got != "SUCCESS" {
		t.Fatal(got)
	}
	w := s.Writes()
	if p := string(w[len(w)-1].Params[0]); !strings.Contains(p, `"size":21474836480`) || !strings.Contains(p, `"exists":false`) {
		t.Fatalf("create payload: %s", p)
	}
	raw := vmOf(t, cs, "beta")["devices"].([]any)
	var id float64
	for _, d := range raw {
		if d.(map[string]any)["type"] == "RAW" {
			id = d.(map[string]any)["id"].(float64)
			if d.(map[string]any)["size_gib"] != float64(20) {
				t.Fatalf("list_vms size: %v", d)
			}
		}
	}
	upd := func(settings map[string]any) *sdk.CallToolResult {
		return call(t, cs, "edit_vm_device", map[string]any{"vm": "beta", "action": "update", "device_id": id, "settings": settings, "confirm": true})
	}
	if got := toolErrCode(t, upd(map[string]any{"size_gib": 1})); got != CodeInvalidInput {
		t.Fatalf("resize: %s", got)
	}
	if got := structured(t, upd(map[string]any{"boot": true}))["state"]; got != "SUCCESS" {
		t.Fatal(got)
	}
	w = s.Writes()
	if p := string(w[len(w)-1].Params[1]); !strings.Contains(p, `"exists":true`) || strings.Contains(p, `"size"`) {
		t.Fatalf("update payload: %s", p)
	}
	if s.Truncations() != 0 {
		t.Fatal("a file was cut")
	}
	// Existing file: exists true, said so in the preview.
	pre = structured(t, addDev(t, cs, "gamma", "RAW", map[string]any{"path": "/mnt/tank/old.img"}, false))
	if !strings.Contains(changeText(pre), "existing file") {
		t.Fatalf("preview: %v", pre)
	}
	structured(t, addDev(t, cs, "gamma", "RAW", map[string]any{"path": "/mnt/tank/old.img"}, true))
	w = s.Writes()
	if !strings.Contains(string(w[len(w)-1].Params[0]), `"exists":true`) {
		t.Fatalf("add existing: %s", w[len(w)-1].Params[0])
	}
}

func changeText(m map[string]any) string {
	var b strings.Builder
	for _, c := range m["changes"].([]any) {
		b.WriteString(c.(map[string]any)["to"].(string) + "\n")
	}
	return b.String()
}

// J1: two parallel adds of one free zvol to two VMs: exactly one wins.
func TestParallelAddsOfOneZvol(t *testing.T) {
	r, s, _ := vmRig(t, nil)
	for round := 0; round < 12; round++ {
		z := "tank/race" + strings.Repeat("x", round)
		s.AddFreeZvol(z)
		var wg sync.WaitGroup
		var mu sync.Mutex
		wins := 0
		for _, vm := range []string{"beta", "gamma"} {
			cs := r.session(t)
			wg.Add(1)
			go func() {
				defer wg.Done()
				res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{Name: "edit_vm_device", Arguments: map[string]any{
					"vm": vm, "action": "add", "type": "DISK", "settings": map[string]any{"path": "/dev/zvol/" + z}, "confirm": true}})
				if err == nil && !res.IsError && strings.Contains(text(res), `"SUCCESS"`) {
					mu.Lock()
					wins++
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		if wins != 1 {
			t.Fatalf("round %d: %d VMs got the zvol", round, wins)
		}
	}
}

// J2: a convert holds its locks until the job is final, past any timeout.
func TestConvertHoldsLocksUntilFinal(t *testing.T) {
	r, s, _ := vmRig(t, func(o *Options) { o.ResponseWait, o.ControlTimeout = 100*time.Millisecond, 150*time.Millisecond })
	cs := r.session(t)
	s.SetJobDuration(900 * time.Millisecond)
	m := structured(t, call(t, cs, "convert_vm_disk", map[string]any{"source": "/dev/zvol/tank/beta-disk", "destination": "/mnt/tank/b.img", "confirm": true}))
	if m["state"] != "RUNNING" {
		t.Fatalf("first answer: %v", m)
	}
	time.Sleep(400 * time.Millisecond) // past the timeout of the old code
	if got := itemErr(t, call(t, cs, "control_vm", map[string]any{"names": []string{"beta"}, "action": "start", "confirm": true})); got != CodeBusy {
		t.Fatalf("start of the source VM mid-copy: %s", got)
	}
	if s.VMState("beta") != "STOPPED" {
		t.Fatal("the source VM was started")
	}
	time.Sleep(900 * time.Millisecond)
	if got := firstOf(t, call(t, cs, "control_vm", map[string]any{"names": []string{"beta"}, "action": "start", "confirm": true}))["state"]; got != "SUCCESS" {
		t.Fatalf("after the job: %v", got)
	}
}

// J3: one convert at a time, and another job's result is not ours.
func TestConvertQueueFull(t *testing.T) {
	r, s, _ := vmRig(t, func(o *Options) { o.ResponseWait = 100 * time.Millisecond })
	cs := r.session(t)
	s.SetJobDuration(700 * time.Millisecond)
	structured(t, call(t, cs, "convert_vm_disk", map[string]any{"source": "/dev/zvol/tank/beta-disk", "destination": "/mnt/tank/b.img", "confirm": true}))
	if got := toolErrCode(t, call(t, cs, "convert_vm_disk", map[string]any{"source": "/dev/zvol/tank/gamma-disk", "destination": "/mnt/tank/g.img", "confirm": true})); got != CodeBusy {
		t.Fatalf("second convert: %s", got)
	}
	time.Sleep(900 * time.Millisecond)
	s.SetJobDuration(0)
	other := s.AddJob("vm.device.convert", map[string]any{"source": "/dev/zvol/tank/zzz", "destination": "/mnt/tank/zzz.img"}, "SUCCESS", 100, "", time.Now(), time.Now())
	s.SetConvertAnswerJob(other)
	m := structured(t, call(t, cs, "convert_vm_disk", map[string]any{"source": "/dev/zvol/tank/gamma-disk", "destination": "/mnt/tank/g.img", "confirm": true}))
	if m["state"] != "FAILED" || !strings.Contains(m["message"].(string), "did not run") {
		t.Fatalf("a foreign job's success was accepted: %v", m)
	}
}

// J4: host hardware and zvols that something else uses.
func TestHostDeviceAndFreeZvol(t *testing.T) {
	r, s, _ := vmRig(t, nil)
	cs := r.session(t)
	pci := func(id string, confirm bool) *sdk.CallToolResult {
		return addDev(t, cs, "beta", "PCI", map[string]any{"pci_device": id}, confirm)
	}
	for id, want := range map[string]string{"pci_0000_00_1f_3": "ahci", "pci_0000_00_00_0": "critical", "pci_nope": "not a passthrough"} {
		res := pci(id, true)
		if toolErrCode(t, res) != CodeHostDevice || !strings.Contains(text(res), want) {
			t.Errorf("%s: %s", id, text(res))
		}
	}
	m := structured(t, pci("pci_0000_01_00_0", false))
	if w := strings.Join(anyStrings(m["warnings"]), " "); !strings.Contains(w, "pci_0000_01_00_1") {
		t.Fatalf("IOMMU group not named: %v", m)
	}
	noWrites(t, s)
	if got := structured(t, pci("pci_0000_01_00_0", true))["state"]; got != "SUCCESS" {
		t.Fatal(got)
	}
	// Zvols: one a share uses is not offered; a free one is.
	if got := toolErrCode(t, addDev(t, cs, "gamma", "DISK", map[string]any{"path": "/dev/zvol/tank/iscsi-lun"}, true)); got != CodeInUse {
		t.Fatalf("zvol outside disk_choices: %s", got)
	}
	if got := toolErrCode(t, call(t, cs, "convert_vm_disk", map[string]any{"source": "/mnt/tank/a.img", "destination": "/dev/zvol/tank/iscsi-lun", "confirm": true})); got != CodeInUse {
		t.Fatalf("convert into a zvol outside disk_choices: %s", got)
	}
	if got := structured(t, addDev(t, cs, "gamma", "DISK", map[string]any{"path": "/dev/zvol/tank/spare"}, true))["state"]; got != "SUCCESS" {
		t.Fatal(got)
	}
	// Options: only usable devices, counted leftovers, no serial.
	res := call(t, cs, "get_vm_options", nil)
	if strings.Contains(text(res), "SERIAL") || strings.Contains(text(res), "0x1111") {
		t.Fatalf("options leak: %s", text(res))
	}
}

func anyStrings(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}

func TestEditVMMinMemoryAndSameName(t *testing.T) {
	r, s, _ := vmRig(t, nil)
	cs := r.session(t)
	structured(t, call(t, cs, "edit_vm", map[string]any{"name": "beta", "settings": map[string]any{"min_memory_mib": 1024}, "confirm": true}))
	m := structured(t, call(t, cs, "edit_vm", map[string]any{"name": "beta", "settings": map[string]any{"min_memory_mib": 0, "name": "beta", "autostart": true}, "confirm": true}))
	w := s.Writes()
	if m["state"] != "SUCCESS" || !strings.Contains(string(w[len(w)-1].Params[1]), `"min_memory":null`) || strings.Contains(string(w[len(w)-1].Params[1]), `"name"`) {
		t.Fatalf("clear: %v %s", m, w[len(w)-1].Params[1])
	}
}

func TestClonePreviewNamesRawFiles(t *testing.T) {
	r, _, _ := vmRig(t, nil)
	cs := r.session(t)
	structured(t, addDev(t, cs, "beta", "RAW", map[string]any{"path": "/mnt/tank/b.img"}, true))
	m := structured(t, call(t, cs, "create_vm", map[string]any{"name": "copy", "clone_from": "beta"}))
	if w := strings.Join(anyStrings(m["warnings"]), " "); !strings.Contains(w, "NOT copied") || !strings.Contains(w, "/mnt/tank/b.img") {
		t.Fatalf("warnings: %v", m["warnings"])
	}
}
