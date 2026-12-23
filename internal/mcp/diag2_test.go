package mcp

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// Reads stream: a 40 MB log read with lines=100000 by several callers at once
// stays far below the 128 MiB container (#137: one call used to hold 82 MiB).
func TestSystemLogsHeapBounded(t *testing.T) {
	d := diagRig(t, allDiagRoles, func(o *Options) { o.TZ = "UTC" })
	nLines := min(60000, bigLogLines) // the race detector is far slower
	line := "Dec 22 10:00:00 nas kernel: " + strings.Repeat("k", 370)
	f, err := os.Create(filepath.Join(d.dir, "kern.log"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < nLines; i++ {
		fmt.Fprintf(f, "%s %06d\n", line, i)
	}
	f.Close()
	cs := d.session(t)
	defer debug.SetGCPercent(debug.SetGCPercent(20))
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var peak atomic.Uint64
	stop := make(chan struct{})
	go func() {
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Millisecond):
				runtime.ReadMemStats(&m)
				if m.HeapAlloc > peak.Load() {
					peak.Store(m.HeapAlloc)
				}
			}
		}
	}()
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m := structured(t, call(t, cs, "get_system_logs", map[string]any{"source": "kernel", "lines": nLines}))
			if m["scanned"] != float64(nLines) || m["truncated"] != true {
				t.Errorf("%v %v", m["scanned"], m["truncated"])
			}
		}()
	}
	wg.Wait()
	close(stop)
	if grew := int64(peak.Load()) - int64(base.HeapAlloc); grew > 40<<20 {
		t.Fatalf("heap grew %d MiB", grew>>20)
	}
}

// A long skip needs no memory: the skipped lines are counted, not held, and
// the pages join up.
func TestSystemLogsSkipPaging(t *testing.T) {
	d := diagRig(t, allDiagRoles, func(o *Options) { o.TZ = "UTC" })
	var ls []string
	for i := 0; i < 20000; i++ {
		ls = append(ls, fmt.Sprintf("Dec 22 10:00:00 nas kernel: row %05d %s", i, strings.Repeat("p", 150)))
	}
	d.write(t, "kern.log", ls...)
	cs := d.session(t)
	m := structured(t, call(t, cs, "get_system_logs", map[string]any{"source": "kernel", "lines": 20000, "skip": 19000}))
	if m["matched"] != float64(20000) || m["truncated"] != nil && m["count"] == float64(0) {
		t.Fatalf("%v", m)
	}
	texts := lineTexts(m)
	if !strings.Contains(texts[len(texts)-1], "row 00999") {
		t.Fatalf("last %q", texts[len(texts)-1])
	}
}

// Secret object data on a QEMU command line is hidden to the end of the line,
// whatever it holds (commas, quotes, spaces), even when contains asks for it.
func TestQEMUDataRedactedToEOL(t *testing.T) {
	d := diagRig(t, allDiagRoles, nil)
	d.fake.AddVM("windows-test", "STOPPED", false)
	d.fake.SetVMLog("windows-test", strings.Join([]string{
		"2026-12-22 14:00:00.000+0000: starting up libvirt version: 10",
		"-object secret,id=a,data=ab,,cdXone \\",
		"-object 'secret,id=b,data=my pass wordTwo' \\",
		`-object {"qom-type":"secret","data":"ab\"cdXthree"} \`,
		"",
	}, "\n"))
	m := structured(t, call(t, d.session(t), "get_system_logs", map[string]any{"source": "vm", "vm": "windows-test", "contains": "secret"}))
	all := strings.Join(lineTexts(m), "\n")
	for _, leak := range []string{"cdXone", "wordTwo", "cdXthree", "pass word"} {
		if strings.Contains(all, leak) {
			t.Fatalf("%q leaked:\n%s", leak, all)
		}
	}
	if strings.Count(all, "[redacted]") != 3 {
		t.Fatalf("%s", all)
	}
}

// If rotation leaves both names on one file between the two opens, it is read once.
func TestSystemLogsSameFileOnce(t *testing.T) {
	d := diagRig(t, allDiagRoles, func(o *Options) { o.TZ = "UTC" })
	d.write(t, "kern.log", "Dec 22 10:00:00 nas kernel: one", "Dec 22 10:00:01 nas kernel: two")
	if err := os.Link(filepath.Join(d.dir, "kern.log"), filepath.Join(d.dir, "kern.log.1")); err != nil {
		t.Fatal(err)
	}
	m := structured(t, call(t, d.session(t), "get_system_logs", map[string]any{"source": "kernel"}))
	if m["count"] != float64(2) || m["scanned"] != float64(2) {
		t.Fatalf("%v", m)
	}
}

// A call waiting for the one read slot gives up at its deadline.
func TestSystemLogsWaitHonoursDeadline(t *testing.T) {
	s := &sysLogTool{sem: make(chan struct{}, 1)}
	s.sem <- struct{}{}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	req := &sdk.CallToolRequest{Extra: &sdk.RequestExtra{TokenInfo: &auth.TokenInfo{Scopes: []string{SystemLogsScope}}}}
	_, _, err := s.get(ctx, req, GetSystemLogsIn{Source: "kernel"})
	if te, ok := err.(*toolError); !ok || te.Code != CodeTimeout {
		t.Fatalf("%v", err)
	}
}
