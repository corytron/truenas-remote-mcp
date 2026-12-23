package truenas_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/truenas"
	"github.com/corytron/truenas-remote-mcp/test/fake"
)

func vmClient(t *testing.T, roles ...string) (*fake.Server, *truenas.Client) {
	t.Helper()
	if roles == nil {
		roles = []string{"VM_DEVICE_READ", "SYSTEM_GENERAL_READ", "REPORTING_READ"}
	}
	roles = append([]string{fake.RoleAlertListRead, fake.RoleAppsRead}, roles...) // what the first sync needs
	s := fake.New(fake.Options{Roles: roles})
	t.Cleanup(s.Close)
	c := start(t, s, func(cfg *truenas.Config) { cfg.MaxFrameBytes = 8 << 20 })
	waitSync(t, c)
	return s, c
}

// The decode keeps no password, serial or QEMU argument text.
func TestVMsDecodeDropsSecrets(t *testing.T) {
	s, c := vmClient(t)
	s.AddVM("windows-test", "RUNNING", true)
	vms, err := c.VMs(context.Background())
	if err != nil || len(vms) != 1 {
		t.Fatalf("%v %v", vms, err)
	}
	v := vms[0]
	if v.Name != "windows-test" || v.Status.State != "RUNNING" || !v.Autostart || !v.CustomQEMUArgs || len(v.Devices) != 3 {
		t.Fatalf("%+v", v)
	}
	var disp truenas.VMDevice
	for _, d := range v.Devices {
		if d.Type == "DISPLAY" {
			disp = d
		}
	}
	if !disp.PasswordSet || disp.Protocol != "SPICE" || disp.Port != 5900 || disp.WebPort != 5901 || !disp.Web {
		t.Fatalf("display %+v", disp)
	}
	dump := fmt.Sprintf("%+v %#v", vms, vms)
	b, _ := json.Marshal(vms)
	for _, secret := range []string{fake.DisplayPassword, fake.DiskSerial, fake.QEMUArgsText} {
		if strings.Contains(dump, secret) || bytes.Contains(b, []byte(secret)) {
			t.Fatalf("%q survived the decode", secret)
		}
	}
	mem, err := c.AvailableVMMemory(context.Background())
	if err != nil || mem != 32<<30 {
		t.Fatalf("%d %v", mem, err)
	}
}

func TestVMsMissingRole(t *testing.T) {
	_, c := vmClient(t, "SYSTEM_GENERAL_READ")
	_, err := c.VMs(context.Background())
	var na *truenas.NotAuthorizedError
	if !errors.As(err, &na) || na.Method != "vm.query" {
		t.Fatalf("%v", err)
	}
}

func TestVMLogDownload(t *testing.T) {
	s, c := vmClient(t)
	id := s.AddVM("windows-test", "STOPPED", false)
	s.SetVMLog("windows-test", "line one\nline two\n")
	data, cut, err := c.VMLog(context.Background(), id)
	if err != nil || cut || string(data) != "line one\nline two\n" {
		t.Fatalf("%q %v %v", data, cut, err)
	}
	if s.Downloads() != 1 {
		t.Fatalf("downloads %d", s.Downloads())
	}
}

// Only the last 8 MiB are kept.
func TestVMLogKeepsTail(t *testing.T) {
	s, c := vmClient(t)
	id := s.AddVM("windows-test", "STOPPED", false)
	big := strings.Repeat("a", truenas.VMLogMax) + strings.Repeat("b", 1000)
	s.SetVMLog("windows-test", big)
	data, cut, err := c.VMLog(context.Background(), id)
	if err != nil || !cut || len(data) != truenas.VMLogMax || !strings.HasSuffix(string(data), strings.Repeat("b", 1000)) {
		t.Fatalf("len %d cut %v err %v", len(data), cut, err)
	}
}

// The path must be /_download/... on the NAS origin; a redirect is not
// followed; an error never carries the URL (it holds a token).
func TestVMLogDownloadPathPinning(t *testing.T) {
	s, c := vmClient(t)
	id := s.AddVM("windows-test", "STOPPED", false)
	s.SetVMLog("windows-test", "x\n")
	for _, p := range []string{
		"/api/current", "/_download/../api/current?auth_token=t", "https://evil.example.net/_download/1?auth_token=t",
		"//evil.example.net/_download/1", "_download/1", "/_download/1\r\nHost: x",
	} {
		s.SetDownloadPath(p)
		if _, _, err := c.VMLog(context.Background(), id); !errors.Is(err, truenas.ErrDownload) {
			t.Errorf("path %q: %v", p, err)
		}
	}
	if s.Downloads() != 0 {
		t.Fatalf("a bad path was fetched: %d", s.Downloads())
	}
	s.SetDownloadPath("")
	s.SetDownloadRedirect(true)
	_, _, err := c.VMLog(context.Background(), id)
	if !errors.Is(err, truenas.ErrDownload) {
		t.Fatalf("redirect: %v", err)
	}
	if strings.Contains(err.Error(), "auth_token") || strings.Contains(err.Error(), "tok") || strings.Contains(err.Error(), "_download") {
		t.Fatalf("error holds the URL: %v", err)
	}
	s.SetDownloadRedirect(false)
	if _, _, err := c.VMLog(context.Background(), id); err != nil {
		t.Fatalf("after: %v", err)
	}
}

// A wrong certificate pin stops the download (and the connection itself).
func TestVMLogNeedsPin(t *testing.T) {
	s := fake.New(fake.Options{Roles: []string{"VM_DEVICE_READ"}})
	defer s.Close()
	c, err := truenas.New(truenas.Config{URL: s.URL(), Username: s.Username(), APIKey: s.APIKey()}) // no fingerprint: probe-only
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.VMLog(context.Background(), 1); err == nil {
		t.Fatal("downloaded without a connection or pin")
	}
}

func TestJobsAndReport(t *testing.T) {
	s, c := vmClient(t)
	now := time.Now()
	s.AddJob("app.upgrade", "nextcloud", "RUNNING", 50, "Created snapshot for upgrade", now, time.Time{})
	s.AddJob("vm.stop", 7, "SUCCESS", 100, "", now, now.Add(30*time.Second))
	js, err := c.Jobs(context.Background(), 1)
	if err != nil || len(js) != 1 || js[0].Method != "vm.stop" || js[0].Target != "7" {
		t.Fatalf("%+v %v", js, err)
	}
	js, _ = c.Jobs(context.Background(), 10)
	if len(js) != 2 || js[1].Target != "nextcloud" || *js[1].Percent != 50 || js[1].Description != "Created snapshot for upgrade" {
		t.Fatalf("%+v", js)
	}
	r, err := c.Report(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.CPU) != 1 || r.CPU[0].Name != "cpu" || r.CPU[0].Mean != 12.34 || r.CPU[0].Peak != 80.5 {
		t.Fatalf("cpu %+v", r.CPU)
	}
	if len(r.Disks) != 2 || r.Disks[0].Name != "sdb" || r.Disks[1].Name != "sda" || r.Interfaces[0].Name != "br0" {
		t.Fatalf("busiest first: %+v %+v", r.Disks, r.Interfaces)
	}
	if strings.Contains(fmt.Sprintf("%+v", r), fake.DiskSerial) || strings.Contains(fmt.Sprintf("%+v", r), "Serial") {
		t.Fatalf("a serial leaked: %+v", r)
	}
	if len(r.Memory) != 1 || len(r.Load) != 3 {
		t.Fatalf("%+v", r)
	}
}

func TestTimezone(t *testing.T) {
	s, c := vmClient(t)
	s.SetTimezone("Europe/Paris")
	if tz, err := c.Timezone(context.Background()); err != nil || tz != "Europe/Paris" {
		t.Fatalf("%q %v", tz, err)
	}
}

func TestShortName(t *testing.T) {
	for in, want := range map[string]string{"sda | Type: SSD | Model: X | Serial: Y": "sda", "br0": "br0", "": "", " | x": ""} {
		if got := truenas.ShortName(in); got != want {
			t.Errorf("%q = %q", in, got)
		}
	}
}

// Many disks over a long window must not make one reply near the 8 MiB frame
// limit, which would drop the shared link (#137).
func TestReportRepliesStaySmall(t *testing.T) {
	s, c := vmClient(t)
	s.SetNetdataDisks(50)
	r, err := c.Report(context.Background(), 1440)
	if err != nil || len(r.Disks) != 50 {
		t.Fatalf("%d disks, %v", len(r.Disks), err)
	}
	if n := s.MaxNetdataReply(); n > 1500<<10 {
		t.Fatalf("largest reply %d bytes", n)
	}
}
