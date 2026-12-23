package truenas

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// readMethods are the only non-write methods the client sends (design §4).
var readMethods = []string{"alert.list", "app.container_log_follow", "app.query", "app.upgrade_summary", "auth.login_ex", "core.get_jobs", "core.subscribe",
	"certificate.query", "disk.query", "disk.temperatures", "pool.query", "pool.scrub.query", "pool.snapshottask.query",
	"system.reboot.info", "system.version", "update.config", "update.status", "core.unsubscribe",
	"vm.query", "vm.get_available_memory", "core.download", "system.general.config", "reporting.netdata_graphs", "reporting.netdata_get_data",
	"vm.device.nic_attach_choices", "vm.device.bind_choices", "vm.device.disk_choices", "vm.device.passthrough_device_choices",
	"vm.device.usb_passthrough_choices", "vm.device.iommu_enabled", "vm.cpu_model_choices", "vm.resolution_choices", "pool.dataset.query"}

// TestWriteAllowlist pins the write path (D27): writeMethods is exactly
// app.upgrade, app.pull_images and the control_app trio (app.start, app.stop,
// app.redeploy), every method literal the package passes to
// call/callOn is a known read, and callWrite gets only allowlisted ones.
func TestWriteAllowlist(t *testing.T) {
	if got := slices.Sorted(maps.Keys(writeMethods)); !slices.Equal(got, []string{"app.pull_images", "app.redeploy", "app.start", "app.stop", "app.upgrade",
		"vm.clone", "vm.create", "vm.delete", "vm.device.convert", "vm.device.create", "vm.device.delete", "vm.device.update",
		"vm.poweroff", "vm.restart", "vm.resume", "vm.start", "vm.stop", "vm.suspend", "vm.update"}) {
		t.Fatalf("writeMethods = %v", got)
	}
	fset := token.NewFileSet()
	files, _ := filepath.Glob("*.go")
	seen := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(af, func(n ast.Node) bool {
			ce, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := ce.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			fn := sel.Sel.Name
			for _, a := range ce.Args {
				lit, ok := a.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				m, _ := strconv.Unquote(lit.Value)
				if !methodRE.MatchString(m) {
					continue
				}
				switch fn {
				case "call", "callOn", "query":
					if !slices.Contains(readMethods, m) {
						t.Errorf("%s: %s(%q) is not a known read method", fset.Position(lit.Pos()), fn, m)
					}
				case "callWrite":
					if !writeMethods[m] {
						t.Errorf("%s: callWrite(%q) is not allowlisted", fset.Position(lit.Pos()), m)
					}
				}
				seen[fn+" "+m] = true
			}
			return true
		})
	}
	for _, w := range []string{"callWrite app.upgrade", "callWrite app.pull_images", "callWrite app.start", "callWrite app.stop", "callWrite app.redeploy",
		"callWrite vm.start", "callWrite vm.poweroff", "callWrite vm.suspend", "callWrite vm.resume", "callWrite vm.stop", "callWrite vm.restart", "callWrite vm.create",
		"callWrite vm.update", "callWrite vm.clone", "callWrite vm.delete", "callWrite vm.device.create", "callWrite vm.device.update", "callWrite vm.device.delete", "callWrite vm.device.convert"} {
		if !seen[w] {
			t.Errorf("expected %s", w)
		}
	}
}

// TestStatsSource pins the one event source the client subscribes to besides
// alert.list: app.stats (APPS_READ), a read.
func TestStatsSource(t *testing.T) {
	if statsSource != `app.stats:{"interval": 2}` {
		t.Fatalf("statsSource = %q", statsSource)
	}
}

var methodRE = regexp.MustCompile(`^[a-z_]+\.[a-z_.]+$`)

// TestNoOtherAppWrites greps the whole module (outside tests and the
// contract tools) for app methods the server must never call. The control
// trio (app.start, app.stop, app.redeploy) may appear only in write.go,
// where callWrite guards them.
func TestNoOtherAppWrites(t *testing.T) {
	bannedAll := regexp.MustCompile(`"app\.(create|delete|update|stop|start|rollback|redeploy)"`)
	bannedExceptControl := regexp.MustCompile(`"app\.(create|delete|update|rollback)"`)
	root := "../.."
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "test" || d.Name() == "tools" || d.Name() == "local" || strings.HasPrefix(d.Name(), ".")) && p != root {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		banned := bannedAll
		if filepath.ToSlash(p) == "../../internal/truenas/write.go" {
			banned = bannedExceptControl
		}
		if m := banned.Find(b); m != nil {
			t.Errorf("%s mentions %s", p, m)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCallWriteRefuses(t *testing.T) {
	c := &Client{pending: map[int64]chan frame{}}
	for _, m := range []string{"app.create", "app.delete", "app.update", "app.rollback", "app.config", "app.get_instance", "system.reboot", "app.query"} {
		if err := c.callWrite(context.Background(), m, nil, nil); !errors.Is(err, ErrWriteRefused) {
			t.Errorf("callWrite(%q) = %v, want ErrWriteRefused", m, err)
		}
	}
	// An allowlisted method gets past the check (and fails only for want of a connection).
	for _, m := range []string{"app.upgrade", "app.pull_images", "app.start", "app.stop", "app.redeploy"} {
		if err := c.callWrite(context.Background(), m, nil, nil); !errors.Is(err, ErrNotConnected) {
			t.Errorf("callWrite(%s) = %v, want ErrNotConnected", m, err)
		}
	}
	for _, m := range []string{"vm.start", "vm.stop", "vm.restart", "vm.poweroff", "vm.suspend", "vm.resume", "vm.create", "vm.update", "vm.clone", "vm.delete", "vm.device.create", "vm.device.update", "vm.device.delete", "vm.device.convert"} {
		if err := c.callWrite(context.Background(), m, nil, nil); !errors.Is(err, ErrNotConnected) {
			t.Errorf("callWrite(%s) = %v, want ErrNotConnected", m, err)
		}
	}
	for _, m := range []string{"vm.migrate", "vm.export", "vm.import", "vm.set_boot_order", "vm.query", "vm.device.query", "vm.stop_force"} {
		if err := c.callWrite(context.Background(), m, nil, nil); !errors.Is(err, ErrWriteRefused) {
			t.Errorf("callWrite(%q) = %v, want ErrWriteRefused", m, err)
		}
	}
	// The power and job helpers take only their own actions.
	if err := c.VMPower(context.Background(), "stop", 1); !errors.Is(err, ErrWriteRefused) {
		t.Errorf("VMPower(stop) = %v", err)
	}
	if _, err := c.VMJob(context.Background(), "poweroff", 1); !errors.Is(err, ErrWriteRefused) {
		t.Errorf("VMJob(poweroff) = %v", err)
	}
	// StartControl takes only the three actions.
	for _, a := range []string{"create", "delete", "update", "rollback", ""} {
		if _, err := c.StartControl(context.Background(), a, "nextcloud"); !errors.Is(err, ErrWriteRefused) {
			t.Errorf("StartControl(%q) = %v, want ErrWriteRefused", a, err)
		}
	}
	if _, err := c.FindControlJob(context.Background(), "delete", "nextcloud", time.Now(), time.Second); !errors.Is(err, ErrWriteRefused) {
		t.Errorf("FindControlJob(delete) = %v", err)
	}
}

// TestNeverSelectOrCall (D30): no string literal in the package names a
// field the health reads must never select, or a method it must never call.
func TestNeverSelectOrCall(t *testing.T) {
	forbidden := map[string]bool{
		"serial": true, "identifier": true, "passwd": true, // disk.query
		"privatekey": true, "certificate": true, "csr": true, // certificate.query
		"app.config": true, "app.get_instance": true, "system.info": true, "boot.get_state": true, "mail.send": true,
		"filesystem.file_tail_follow": true, "command_line_args": true,
	}
	fset := token.NewFileSet()
	files, _ := filepath.Glob("*.go")
	if len(files) == 0 {
		t.Fatal("no Go files to scan")
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(af, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if v, _ := strconv.Unquote(lit.Value); forbidden[v] {
					t.Errorf("%s: forbidden literal %s", fset.Position(lit.Pos()), lit.Value)
				}
			}
			return true
		})
	}
}

// TestNoCommandLineArgsInWritePayloads (D37): no struct type or field of a VM
// write payload may carry command_line_args, in a name or a tag. The read
// model (vm.go) is allowed to know it exists, to say "custom args set".
func TestNoCommandLineArgsInWritePayloads(t *testing.T) {
	fset := token.NewFileSet()
	af, err := parser.ParseFile(fset, "vmwrite.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	ast.Inspect(af, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Field:
			for _, nm := range x.Names {
				if strings.Contains(strings.ToLower(nm.Name), "commandline") || strings.Contains(strings.ToLower(nm.Name), "qemu") {
					t.Errorf("%s: field %s", fset.Position(nm.Pos()), nm.Name)
				}
			}
			if x.Tag != nil && strings.Contains(x.Tag.Value, "command_line_args") {
				t.Errorf("%s: tag %s", fset.Position(x.Pos()), x.Tag.Value)
			}
		case *ast.BasicLit:
			if strings.Contains(x.Value, "command_line_args") {
				t.Errorf("%s: literal %s", fset.Position(x.Pos()), x.Value)
			}
		}
		return true
	})
	b, _ := json.Marshal(VMSettings{})
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if len(m) != 0 {
		t.Errorf("empty settings serialize to %s", b)
	}
	full := VMDeviceAttrs{DType: "DISPLAY", Password: new(string)}
	if strings.Contains(fmt.Sprintf("%v %+v %#v %s", full, full, full, full), "Password") {
		t.Error("device attributes print their fields")
	}
}
