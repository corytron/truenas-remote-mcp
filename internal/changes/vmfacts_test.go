package changes

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/truenas"
)

// vmSource is a live source whose VMs and VM error the test sets.
type vmSource struct {
	mu  sync.Mutex
	vms []truenas.VM
	err error
}

func (s *vmSource) set(err error, vms ...truenas.VM) {
	s.mu.Lock()
	s.vms, s.err = vms, err
	s.mu.Unlock()
}
func (s *vmSource) Snapshot() ([]truenas.Alert, uint64, truenas.State) {
	return nil, 1, truenas.State{Synced: true, Connected: true}
}
func (s *vmSource) Apps(context.Context) ([]truenas.App, error)                   { return nil, nil }
func (s *vmSource) Pools(context.Context) ([]truenas.Pool, error)                 { return nil, nil }
func (s *vmSource) SnapshotTasks(context.Context) ([]truenas.SnapshotTask, error) { return nil, nil }
func (s *vmSource) UpdateStatus(context.Context) (truenas.UpdateStatus, error) {
	return truenas.UpdateStatus{}, nil
}
func (s *vmSource) RebootInfo(context.Context) (truenas.RebootInfo, error) {
	return truenas.RebootInfo{}, nil
}
func (s *vmSource) Certificates(context.Context) ([]truenas.Certificate, error) { return nil, nil }
func (s *vmSource) VMs(context.Context) ([]truenas.VM, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.vms, s.err
}

func vm(name, state string) truenas.VM {
	return truenas.VM{Name: name, Status: truenas.VMStatus{State: state}}
}

func vmEntries(es []Entry) []Entry {
	var out []Entry
	for _, e := range es {
		if e.Kind == HealthChanged && e.FactType == "vm" {
			out = append(out, e)
		}
	}
	return out
}

func TestVMStateFacts(t *testing.T) {
	st := openAt(t, filepath.Join(t.TempDir(), "c.db"))
	defer st.Close()
	src := &vmSource{}
	var logs bytes.Buffer
	tr := &Tracker{Store: st, Source: src, Log: slog.New(slog.NewTextHandler(&logs, nil))}
	poll := func() []Entry {
		t.Helper()
		es, err := tr.Poll(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return vmEntries(es)
	}

	// First poll: every VM is journaled, prev_value "".
	src.set(nil, vm("windows-test", "RUNNING"), vm("linux-test", "STOPPED"))
	es := poll()
	if len(es) != 2 || es[0].Subject != "linux-test" || es[0].Value != "STOPPED" || es[0].PrevValue != "" || es[1].Subject != "windows-test" || es[1].Fact != "state" {
		t.Fatalf("first: %+v", es)
	}
	// Nothing changed: nothing journaled.
	if es := poll(); len(es) != 0 {
		t.Fatalf("steady: %+v", es)
	}
	// A crash is news on the next poll.
	src.set(nil, vm("windows-test", "STOPPED"), vm("linux-test", "STOPPED"))
	es = poll()
	if len(es) != 1 || es[0].Subject != "windows-test" || es[0].Value != "STOPPED" || es[0].PrevValue != "RUNNING" {
		t.Fatalf("crash: %+v", es)
	}
	// vm.query fails: no facts change, none appear gone, the failure is logged.
	src.set(errors.New("boom"))
	if es := poll(); len(es) != 0 {
		t.Fatalf("failed query changed facts: %+v", es)
	}
	if !strings.Contains(logs.String(), "vm.query failed") {
		t.Fatalf("no log: %s", logs.String())
	}
	// Back again, unchanged: still nothing (the facts were kept).
	src.set(nil, vm("windows-test", "STOPPED"), vm("linux-test", "STOPPED"))
	if es := poll(); len(es) != 0 {
		t.Fatalf("after failure: %+v", es)
	}
	// A deleted VM disappears (value "").
	src.set(nil, vm("windows-test", "STOPPED"))
	es = poll()
	if len(es) != 1 || es[0].Subject != "linux-test" || es[0].Value != "" || es[0].PrevValue != "STOPPED" {
		t.Fatalf("gone: %+v", es)
	}
}

// A key without the VM role is an unpolled source: no journal entries, no
// effect on the rest, and one log line however many polls.
func TestVMMissingRoleLogsOnce(t *testing.T) {
	st := openAt(t, filepath.Join(t.TempDir(), "c.db"))
	defer st.Close()
	src := &vmSource{}
	var logs bytes.Buffer
	tr := &Tracker{Store: st, Source: src, Log: slog.New(slog.NewTextHandler(&logs, nil)), Now: func() time.Time { return time.Unix(1e9, 0) }}
	src.set(nil, vm("windows-test", "RUNNING"))
	if es, _ := tr.Poll(context.Background()); len(vmEntries(es)) != 1 {
		t.Fatalf("%+v", es)
	}
	src.set(&truenas.NotAuthorizedError{Method: "vm.query"})
	for i := 0; i < 5; i++ {
		es, err := tr.Poll(context.Background())
		if err != nil || len(vmEntries(es)) != 0 {
			t.Fatalf("poll %d: %v %+v", i, err, es)
		}
	}
	if n := strings.Count(logs.String(), "vm.query refused"); n != 1 {
		t.Fatalf("logged %d times:\n%s", n, logs.String())
	}
	if strings.Contains(logs.String(), "level=ERROR") {
		t.Fatalf("errors logged:\n%s", logs.String())
	}
	// Role added: facts resume (unchanged, so nothing new), and a later refusal logs again.
	src.set(nil, vm("windows-test", "RUNNING"))
	if es, _ := tr.Poll(context.Background()); len(vmEntries(es)) != 0 {
		t.Fatalf("%+v", es)
	}
	src.set(&truenas.NotAuthorizedError{Method: "vm.query"})
	tr.Poll(context.Background())
	if n := strings.Count(logs.String(), "vm.query refused"); n != 2 {
		t.Fatalf("logged %d times", n)
	}
}
