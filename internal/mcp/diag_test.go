package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/truenas"
	"github.com/corytron/truenas-remote-mcp/test/fake"
)

const diagScopes = "truenas:read truenas:system:logs offline_access"

var diagNow = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

type diag struct {
	*rig
	fake *fake.Server
	dir  string // the host log mount
	logs *lockedBuf
}

var allDiagRoles = []string{fake.RoleAlertListRead, fake.RoleAppsRead, "VM_DEVICE_READ", "SYSTEM_GENERAL_READ", "REPORTING_READ"}

// diagRig is a real client against the fake, a temp dir as the /var/log
// mount, and every log line (client and server) captured.
func diagRig(t *testing.T, roles []string, mod func(*Options)) *diag {
	t.Helper()
	s := fake.New(fake.Options{Roles: roles})
	t.Cleanup(s.Close)
	buf := &lockedBuf{}
	log := slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, err := truenas.New(truenas.Config{URL: s.URL(), Username: s.Username(), APIKey: s.APIKey(), Fingerprint: s.Fingerprint(),
		RequestTimeout: 2 * time.Second, Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = c.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, _, st := c.Snapshot(); st.Live() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("client never synced with the fake")
		}
	}
	dir := t.TempDir()
	r := newRig(t, c, newStore(t), func(o *Options) {
		o.SystemLogs, o.HostLogDir, o.Log, o.Now = true, dir, log, func() time.Time { return diagNow }
		if mod != nil {
			mod(o)
		}
	})
	r.good = r.auth.tokenScope(t, "diag", resource, time.Hour, diagScopes)
	return &diag{r, s, dir, buf}
}

func (d *diag) write(t *testing.T, name string, lines ...string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(d.dir, name), []byte(strings.Join(lines, "\n")+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
}

// noSecrets fails if any placeholder secret is in s.
func noSecrets(t *testing.T, what, s string, extra ...string) {
	t.Helper()
	for _, secret := range append([]string{fake.DisplayPassword, fake.DiskSerial, fake.QEMUArgsText, "auth_token", "job-arg-secret", "job-secret-trace", "never-returned"}, extra...) {
		if strings.Contains(s, secret) {
			t.Fatalf("%s contains %q:\n%s", what, secret, s)
		}
	}
}

func lineTexts(m map[string]any) []string {
	var out []string
	for _, l := range m["lines"].([]any) {
		out = append(out, l.(map[string]any)["text"].(string))
	}
	return out
}

func hasLine(m map[string]any, sub string) (string, bool) {
	for _, l := range m["lines"].([]any) {
		lm := l.(map[string]any)
		if strings.Contains(lm["text"].(string), sub) {
			tm, _ := lm["time"].(string)
			return tm, true
		}
	}
	return "", false
}

func TestListVMs(t *testing.T) {
	d := diagRig(t, allDiagRoles, nil)
	d.fake.AddVM("windows-test", "RUNNING", true)
	d.fake.AddVM("linux-test", "STOPPED", false)
	cs := d.session(t)
	res := call(t, cs, "list_vms", nil)
	m := structured(t, res)
	if m["reachable"] != true || m["count"] != float64(2) || m["available_memory_mib"] != float64(32768) {
		t.Fatalf("%v", m)
	}
	vms := m["vms"].([]any)
	first := vms[0].(map[string]any) // sorted by name
	if first["name"] != "linux-test" || first["state"] != "STOPPED" || first["autostart"] != false || first["custom_qemu_args"] != true {
		t.Fatalf("%v", first)
	}
	w := vms[1].(map[string]any)
	if w["state"] != "RUNNING" || w["autostart"] != true || w["bootloader"] != "UEFI" || w["tpm"] != true || w["memory_mib"] != float64(4096) || w["shutdown_timeout_s"] != float64(90) {
		t.Fatalf("%v", w)
	}
	var disp map[string]any
	for _, dv := range w["devices"].([]any) {
		if dv := dv.(map[string]any); dv["type"] == "DISPLAY" {
			disp = dv
		}
	}
	if disp["password_set"] != true || disp["protocol"] != "SPICE" || !strings.Contains(disp["summary"].(string), "password set") {
		t.Fatalf("display %v", disp)
	}
	b, _ := json.Marshal(res)
	noSecrets(t, "list_vms output", string(b))
	// overview: the VM part.
	ov := structured(t, call(t, cs, "get_overview", nil))
	vo := ov["vms"].(map[string]any)
	if vo["count"] != float64(2) || len(vo["stopped_autostart"].([]any)) != 0 { // other parts lack their roles here
		t.Fatalf("%v", ov)
	}
	noSecrets(t, "server and client log", d.logs.String())
}

// The scenario of the issue: a VM stopped in the middle of the night. The VM
// is STOPPED with autostart on, its QEMU log says reason=crashed, and the
// kernel log has a segfault at the same moment, in the NAS's local time.
func TestCrashScenarioEndToEnd(t *testing.T) {
	d := diagRig(t, allDiagRoles, nil)
	d.fake.AddVM("windows-test", "STOPPED", true)
	d.fake.AddVM("linux-test", "RUNNING", true)
	d.fake.SetVMLog("windows-test", `2026-12-22 14:00:00.000+0000: starting up libvirt version: 10.0.0, package: x, qemu version: 8.2.0, kernel: 6.12, hostname: nas
LC_ALL=C \
PATH=/usr/bin \
HOME=/var/lib/libvirt/qemu/domain-1-windows-test \
/usr/bin/qemu-system-x86_64 \
-name guest=windows-test,debug-threads=on \
-object '{"qom-type":"secret","id":"sec0","data":"c2VjcmV0LWRhdGE="}' \
-spice port=5900,password-secret=sec0 \
2026-12-22T15:00:00.000000Z qemu-system-x86_64: warning: host doesn't support requested feature
2026-12-22 15:31:09.108+0000: shutting down, reason=crashed
`)
	d.write(t, "kern.log",
		"Dec 22 09:00:00 nas kernel: unrelated line",
		"Dec 22 10:31:07 nas kernel: SPICE Worker[80854]: segfault at 7f65 ip 0000 sp 0000 error 4 in libc.so.6[7f65+1000]",
		"Dec 22 10:31:09 nas kernel: br0: port 2(vnet0) entered disabled state")
	cs := d.session(t)

	ov := structured(t, call(t, cs, "get_overview", nil))
	if sa := ov["vms"].(map[string]any)["stopped_autostart"].([]any); len(sa) != 1 || sa[0] != "windows-test" {
		t.Fatalf("overview: %v", ov["vms"])
	}
	vms := structured(t, call(t, cs, "list_vms", nil))["vms"].([]any)
	if v := vms[1].(map[string]any); v["name"] != "windows-test" || v["state"] != "STOPPED" || v["autostart"] != true {
		t.Fatalf("%v", v)
	}

	vl := structured(t, call(t, cs, "get_system_logs", map[string]any{"source": "vm", "vm": "windows-test"}))
	crashT, ok := hasLine(vl, "reason=crashed")
	if !ok || crashT != "2026-12-22T15:31:09Z" || vl["vm"] != "windows-test" {
		t.Fatalf("vm log: %v", vl)
	}
	// The start block's command line is hidden unless asked for.
	for _, l := range lineTexts(vl) {
		if strings.HasPrefix(l, "-") || strings.HasPrefix(l, "HOME=") || strings.HasPrefix(l, "/usr/bin/qemu") {
			t.Errorf("command line shown: %q", l)
		}
	}
	if _, ok := hasLine(vl, "starting up libvirt"); !ok {
		t.Errorf("start line missing: %v", lineTexts(vl))
	}
	kl := structured(t, call(t, cs, "get_system_logs", map[string]any{"source": "kernel", "contains": "segfault"}))
	segT, ok := hasLine(kl, "segfault at")
	if !ok {
		t.Fatalf("kernel: %v", kl)
	}
	ct, _ := time.Parse(time.RFC3339, crashT)
	st, _ := time.Parse(time.RFC3339, segT)
	if segT != "2026-12-22T15:31:07Z" || ct.Sub(st) != 2*time.Second {
		t.Fatalf("segfault at %s, crash at %s", segT, crashT)
	}
	// until / since narrow the kernel log to that moment.
	kl = structured(t, call(t, cs, "get_system_logs", map[string]any{"source": "kernel", "since": "2026-12-22T15:31:00Z", "until": "2026-12-22T15:31:08Z"}))
	if kl["count"] != float64(1) || kl["matched"] != float64(1) {
		t.Fatalf("window: %v", kl)
	}

	// With contains, the command line is searchable; secret data is still hidden.
	q := structured(t, call(t, cs, "get_system_logs", map[string]any{"source": "vm", "vm": "windows-test", "contains": "secret"}))
	all := strings.Join(lineTexts(q), "\n")
	if !strings.Contains(all, "qom-type") || strings.Contains(all, "c2VjcmV0LWRhdGE=") || !strings.Contains(all, "[redacted]") {
		t.Fatalf("contains secret: %s", all)
	}
	// The VM log was fetched with a single-use URL: nothing in the logs.
	noSecrets(t, "logs", d.logs.String())
	if d.fake.Downloads() != 2 {
		t.Fatalf("downloads %d", d.fake.Downloads())
	}
}

func TestSystemLogsRotationAndNewYear(t *testing.T) {
	d := diagRig(t, allDiagRoles, func(o *Options) { o.Now = func() time.Time { return time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC) } })
	d.write(t, "kern.log", "Jan  1 00:30:00 nas kernel: new year line", "Jan  1 08:00:00 nas kernel: newest")
	d.write(t, "kern.log.1", "Dec 30 12:00:00 nas kernel: old rotated", "Dec 31 23:59:59 nas kernel: last of last year")
	cs := d.session(t)
	m := structured(t, call(t, cs, "get_system_logs", map[string]any{"source": "kernel"}))
	if m["count"] != float64(4) || m["incomplete"] != nil {
		t.Fatalf("%v", m)
	}
	texts := lineTexts(m)
	if !strings.Contains(texts[0], "old rotated") || !strings.Contains(texts[3], "newest") {
		t.Fatalf("order: %v", texts)
	}
	ls := m["lines"].([]any)
	got := []string{}
	for _, l := range ls {
		got = append(got, l.(map[string]any)["time"].(string))
	}
	want := []string{"2026-12-30T17:00:00Z", "2027-01-01T04:59:59Z", "2027-01-01T05:30:00Z", "2027-01-01T13:00:00Z"} // New York, UTC-5
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("times %v, want %v", got, want)
	}
	// lines reaches into the rotation only as far as needed.
	m = structured(t, call(t, cs, "get_system_logs", map[string]any{"source": "kernel", "lines": 3}))
	if m["count"] != float64(3) || m["scanned"] != float64(3) {
		t.Fatalf("%v", m)
	}
	// since stops the scan.
	m = structured(t, call(t, cs, "get_system_logs", map[string]any{"source": "kernel", "since": "2027-01-01T00:00:00Z"}))
	if m["count"] != float64(3) {
		t.Fatalf("%v", m)
	}
	// The TZ setting wins over the NAS's own timezone.
	d2 := diagRig(t, allDiagRoles, func(o *Options) {
		o.TZ, o.Now = "UTC", func() time.Time { return time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC) }
	})
	d2.write(t, "syslog", "Jan  1 00:30:00 nas app: x")
	m = structured(t, call(t, d2.session(t), "get_system_logs", map[string]any{"source": "system"}))
	if tm, _ := hasLine(m, "app: x"); tm != "2027-01-01T00:30:00Z" {
		t.Fatalf("TZ: %v", m)
	}
}

func TestSystemLogsFiltersAndPaging(t *testing.T) {
	d := diagRig(t, allDiagRoles, nil)
	var lines []string
	for i := 0; i < 300; i++ {
		lvl := "ok"
		if i%100 == 7 {
			lvl = "ERROR"
		}
		lines = append(lines, fmt.Sprintf("Dec 22 10:%02d:%02d nas kernel: row %03d %s %s", i/60, i%60, i, lvl, strings.Repeat("p", 300)))
	}
	d.write(t, "kern.log", lines...)
	cs := d.session(t)
	m := structured(t, call(t, cs, "get_system_logs", map[string]any{"source": "kernel", "lines": 300, "level": "error"}))
	if m["matched"] != float64(3) || m["scanned"] != float64(300) {
		t.Fatalf("level: %v", m)
	}
	m = structured(t, call(t, cs, "get_system_logs", map[string]any{"source": "kernel", "lines": 300}))
	if m["truncated"] != true || m["next_skip"] == nil {
		t.Fatalf("cap: %v", m)
	}
	next := int(m["next_skip"].(float64))
	m2 := structured(t, call(t, cs, "get_system_logs", map[string]any{"source": "kernel", "lines": 300, "skip": next}))
	if _, ok := hasLine(m2, fmt.Sprintf("row %03d", 299-next)); !ok {
		t.Fatalf("skip %d did not continue: %v", next, lineTexts(m2)[len(lineTexts(m2))-1][:40])
	}
	for _, c := range []struct {
		args map[string]any
		code string
	}{
		{map[string]any{"source": "auth"}, "invalid_input"},
		{map[string]any{"source": ""}, "invalid_input"},
		{map[string]any{"source": "../auth.log"}, "invalid_input"},
		{map[string]any{"source": "kernel", "vm": "x"}, "invalid_input"},
		{map[string]any{"source": "kernel", "since": "yesterday"}, "invalid_input"},
		{map[string]any{"source": "kernel", "until": "yesterday"}, "invalid_input"},
		{map[string]any{"source": "kernel", "level": "info"}, "invalid_input"},
		{map[string]any{"source": "kernel", "skip": 5, "lines": 5}, "invalid_input"},
		{map[string]any{"source": "vm", "vm": "nope"}, "unknown_vm"},
		{map[string]any{"source": "vm"}, "unknown_vm"},
	} {
		if got := toolErrCode(t, call(t, cs, "get_system_logs", c.args)); got != c.code {
			t.Errorf("%v: code %q, want %q", c.args, got, c.code)
		}
	}
}

func TestSystemLogsScopeAndMount(t *testing.T) {
	d := diagRig(t, allDiagRoles, nil)
	d.fake.AddVM("windows-test", "STOPPED", false)
	d.fake.SetVMLog("windows-test", "2026-12-22 15:31:09.108+0000: shutting down, reason=shutdown\n")
	// Without the scope.
	d.good = d.auth.tokenScope(t, "plain", resource, time.Hour, "truenas:read offline_access")
	if got := toolErrCode(t, call(t, d.session(t), "get_system_logs", map[string]any{"source": "vm", "vm": "windows-test"})); got != "insufficient_scope" {
		t.Fatalf("code %q", got)
	}
	d.good = d.auth.tokenScope(t, "diag2", resource, time.Hour, diagScopes)
	cs := d.session(t)
	// No mount: kernel and system say not_configured, naming the setting; vm works.
	d2 := diagRig(t, allDiagRoles, func(o *Options) { o.HostLogDir = filepath.Join(t.TempDir(), "not-mounted") })
	d2.fake.AddVM("windows-test", "STOPPED", false)
	d2.fake.SetVMLog("windows-test", "2026-12-22 15:31:09.108+0000: shutting down, reason=shutdown\n")
	cs2 := d2.session(t)
	for _, src := range []string{"kernel", "system"} {
		res := call(t, cs2, "get_system_logs", map[string]any{"source": src})
		if code := toolErrCode(t, res); code != "not_configured" || !strings.Contains(text(res), "TRUENAS_MCP_HOST_LOG_DIR") {
			t.Fatalf("%s: %s", src, text(res))
		}
	}
	if m := structured(t, call(t, cs2, "get_system_logs", map[string]any{"source": "vm", "vm": "windows-test"})); m["count"] != float64(1) {
		t.Fatalf("vm without a mount: %v", m)
	}
	// Mounted but the file is missing (nothing logged yet).
	if code := toolErrCode(t, call(t, cs, "get_system_logs", map[string]any{"source": "kernel"})); code != "not_configured" {
		t.Fatalf("missing file: %q", code)
	}
}

// A symlinked log (to a file outside the log names) is refused, and its
// content never appears.
func TestSystemLogsSymlinkRefused(t *testing.T) {
	d := diagRig(t, allDiagRoles, nil)
	other := filepath.Join(t.TempDir(), "auth.log")
	os.WriteFile(other, []byte("Dec 22 10:00:00 nas sshd: password-leak-canary\n"), 0o600)
	if err := os.Symlink(other, filepath.Join(d.dir, "kern.log")); err != nil {
		t.Fatal(err)
	}
	d.write(t, "syslog", "Dec 22 10:00:00 nas app: fine")
	os.Remove(filepath.Join(d.dir, "syslog.1"))
	os.Symlink(other, filepath.Join(d.dir, "syslog.1")) // a rotated symlink is skipped, not read
	cs := d.session(t)
	res := call(t, cs, "get_system_logs", map[string]any{"source": "kernel"})
	if toolErrCode(t, res) != "not_configured" || strings.Contains(text(res), "canary") {
		t.Fatalf("%s", text(res))
	}
	m := structured(t, call(t, cs, "get_system_logs", map[string]any{"source": "system"}))
	b, _ := json.Marshal(m)
	if strings.Contains(string(b), "canary") || m["count"] != float64(1) {
		t.Fatalf("%s", b)
	}
	// Files other than the constants are out of reach, whatever the mount holds.
	d.write(t, "auth.log", "Dec 22 10:00:00 nas sshd: auth-canary")
	for _, src := range []string{"auth.log", "auth", "audit"} {
		call(t, cs, "get_system_logs", map[string]any{"source": src})
	}
}

func TestSystemLogsMissingRoles(t *testing.T) {
	// No VM role: list_vms and the VM log say which role; the overview names the part.
	d := diagRig(t, []string{fake.RoleAlertListRead, fake.RoleAppsRead}, nil)
	d.write(t, "kern.log", "Dec 22 10:00:00 nas kernel: x")
	cs := d.session(t)
	res := call(t, cs, "list_vms", nil)
	if toolErrCode(t, res) != "missing_role" || !strings.Contains(text(res), "VM_DEVICE_READ") {
		t.Fatalf("%s", text(res))
	}
	res = call(t, cs, "get_system_logs", map[string]any{"source": "vm", "vm": "x"})
	if toolErrCode(t, res) != "missing_role" || !strings.Contains(text(res), "VM_DEVICE_READ") {
		t.Fatalf("%s", text(res))
	}
	ov := structured(t, call(t, cs, "get_overview", nil))
	found := false
	for _, e := range ov["errors"].([]any) {
		if e := e.(map[string]any); e["part"] == "vms" && e["code"] == "missing_role" {
			found = true
		}
	}
	if !found || ov["vms"].(map[string]any)["count"] != float64(0) {
		t.Fatalf("%v", ov["errors"])
	}
	// No timezone role and no TZ: kernel says so; with TZ it works.
	res = call(t, cs, "get_system_logs", map[string]any{"source": "kernel"})
	if toolErrCode(t, res) != "missing_role" || !strings.Contains(text(res), "SYSTEM_GENERAL_READ") {
		t.Fatalf("%s", text(res))
	}
	d3 := diagRig(t, []string{fake.RoleAlertListRead, fake.RoleAppsRead}, func(o *Options) { o.TZ = "America/New_York" })
	d3.write(t, "kern.log", "Dec 22 10:00:00 nas kernel: x")
	if m := structured(t, call(t, d3.session(t), "get_system_logs", map[string]any{"source": "kernel"})); m["count"] != float64(1) {
		t.Fatalf("%v", m)
	}
}

func TestVMLogDownloadFailureHidesURL(t *testing.T) {
	d := diagRig(t, allDiagRoles, nil)
	d.fake.AddVM("windows-test", "STOPPED", false)
	cs := d.session(t)
	for _, mod := range []func(){
		func() { d.fake.SetDownloadPath("https://evil.example.net/_download/1?auth_token=t") },
		func() { d.fake.SetDownloadPath(""); d.fake.SetDownloadRedirect(true) },
	} {
		mod()
		res := call(t, cs, "get_system_logs", map[string]any{"source": "vm", "vm": "windows-test"})
		if toolErrCode(t, res) != "nas_error" {
			t.Fatalf("%s", text(res))
		}
		noSecrets(t, "error text", text(res), "evil.example.net")
		noSecrets(t, "logs", d.logs.String(), "evil.example.net")
	}
}

func TestListJobs(t *testing.T) {
	d := diagRig(t, allDiagRoles, nil)
	now := time.Now()
	d.fake.AddJob("app.upgrade", "nextcloud", "RUNNING", 50, "Created snapshot for upgrade", now.Add(-time.Minute), time.Time{})
	d.fake.AddJob("vm.stop", 7, "SUCCESS", 100, "", now.Add(-time.Hour), now.Add(-time.Hour+30*time.Second))
	d.fake.AddJob("app.start", "plex", "FAILED", 0, "password=hunter2 failed", now.Add(-time.Hour), now.Add(-time.Hour+time.Second))
	cs := d.session(t)
	res := call(t, cs, "list_jobs", nil)
	m := structured(t, res)
	jobs := m["jobs"].([]any)
	if m["count"] != float64(3) || jobs[0].(map[string]any)["method"] != "app.start" {
		t.Fatalf("%v", m)
	}
	var up map[string]any
	for _, j := range jobs {
		if j := j.(map[string]any); j["method"] == "app.upgrade" {
			up = j
		}
	}
	if up["target"] != "nextcloud" || up["percent"] != float64(50) || up["progress"] != "Created snapshot for upgrade" || up["state"] != "RUNNING" {
		t.Fatalf("%v", up)
	}
	b, _ := json.Marshal(res)
	noSecrets(t, "list_jobs", string(b), "hunter2")
	if !strings.Contains(string(b), "password=[redacted]") || !strings.Contains(string(b), `"duration_s":30`) {
		t.Fatalf("%s", b)
	}
	// Filters.
	if m := structured(t, call(t, cs, "list_jobs", map[string]any{"method_prefix": "vm."})); m["count"] != float64(1) {
		t.Fatalf("%v", m)
	}
	if m := structured(t, call(t, cs, "list_jobs", map[string]any{"state": "FAILED", "limit": 1})); m["count"] != float64(1) || m["jobs"].([]any)[0].(map[string]any)["error"] == nil {
		t.Fatalf("%v", m)
	}
	if got := toolErrCode(t, call(t, cs, "list_jobs", map[string]any{"state": "done"})); got != "invalid_input" {
		t.Fatalf("%q", got)
	}
}

func TestGetSystemLoad(t *testing.T) {
	d := diagRig(t, allDiagRoles, nil)
	cs := d.session(t)
	res := call(t, cs, "get_system_load", map[string]any{"minutes": 5})
	m := structured(t, res)
	if m["minutes"] != float64(5) {
		t.Fatalf("%v", m)
	}
	cpu := m["cpu"].([]any)[0].(map[string]any)
	if cpu["name"] != "cpu" || cpu["mean"] != 12.3 || cpu["peak"] != 80.5 {
		t.Fatalf("cpu %v", cpu)
	}
	disks := m["disks"].([]any)
	if len(disks) != 2 || disks[0].(map[string]any)["name"] != "sdb" {
		t.Fatalf("disks %v", disks)
	}
	if m["interfaces"].([]any)[0].(map[string]any)["name"] != "br0" || len(m["load"].([]any)) != 3 {
		t.Fatalf("%v", m)
	}
	b, _ := json.Marshal(res)
	noSecrets(t, "get_system_load", string(b), "Serial", "Model: ")
	if structured(t, call(t, cs, "get_system_load", map[string]any{"minutes": 99999}))["minutes"] != float64(1440) {
		t.Fatal("minutes not capped")
	}
	// Missing role names REPORTING_READ.
	d2 := diagRig(t, []string{fake.RoleAlertListRead, fake.RoleAppsRead}, nil)
	res = call(t, d2.session(t), "get_system_load", nil)
	if toolErrCode(t, res) != "missing_role" || !strings.Contains(text(res), "REPORTING_READ") {
		t.Fatalf("%s", text(res))
	}
}

// Unreachable NAS: the new reads return empty lists, not stale data.
func TestDiagToolsLinkDown(t *testing.T) {
	r := newRig(t, &stubSource{st: truenas.State{}}, newStore(t), func(o *Options) { o.SystemLogs = true })
	cs := r.session(t)
	for _, n := range []string{"list_vms", "list_jobs", "get_system_load"} {
		m := structured(t, call(t, cs, n, nil))
		if m["reachable"] != false {
			t.Errorf("%s: %v", n, m)
		}
	}
}
