package mcp

import (
	"context"
	"errors"
	"fmt"
	"github.com/corytron/truenas-remote-mcp/test/fake"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"strings"
	"testing"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/truenas"
)

func evAt(data string, ts time.Time) truenas.LogEvent {
	s := ts.UTC().Format("2006-01-02 15:04:05.000000-07:00")
	return truenas.LogEvent{Data: data, Timestamp: &s}
}

func runFilter(evs []truenas.LogEvent, budget int, contains string, since time.Time, level string, skip int) AppLogs {
	a := newLogAcc(budget, strings.ToLower(contains), since, level, skip)
	for _, e := range evs {
		a.add(e)
	}
	var r AppLogs
	a.finish(&r)
	return r
}

func TestLevelFilter(t *testing.T) {
	var evs []truenas.LogEvent
	for _, d := range []string{"ERROR a", "fatal b", "WARN c", "warning d", "INFO e", "terrorism f", `{"level":"error","m":"g"}`, `{"level":"warn","m":"h"}`, "debug i", "[panic] j", "ERR k", "informational"} {
		evs = append(evs, truenas.LogEvent{Data: d})
	}
	texts := func(r AppLogs) string {
		var s []string
		for _, l := range r.Lines {
			s = append(s, l.Text[:min(5, len(l.Text))])
		}
		return strings.Join(s, "|")
	}
	if r := runFilter(evs, MaxLogBytes, "", time.Time{}, "error", 0); r.Matched != 5 || r.Scanned != 12 {
		t.Fatalf("error: %d matched: %s", r.Matched, texts(r))
	}
	if r := runFilter(evs, MaxLogBytes, "", time.Time{}, "warning", 0); r.Matched != 8 {
		t.Fatalf("warning: %d matched: %s", r.Matched, texts(r))
	}
}

func TestFilterAfterRedaction(t *testing.T) {
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	evs := []truenas.LogEvent{
		evAt("connecting with password=hunter2 to db", base),
		evAt("Disk Full on pool", base.Add(time.Minute)),
		evAt("later line", base.Add(2*time.Minute)),
		{Data: "no time at all disk full"},
	}
	if r := runFilter(evs, MaxLogBytes, "hunter2", time.Time{}, "", 0); r.Matched != 0 || r.Scanned != 4 {
		t.Fatalf("matched a redacted secret: %+v", r)
	}
	if r := runFilter(evs, MaxLogBytes, "[redacted]", time.Time{}, "", 0); r.Matched != 1 || strings.Contains(r.Lines[0].Text, "hunter2") {
		t.Fatalf("redacted match: %+v", r)
	}
	if r := runFilter(evs, MaxLogBytes, "DISK full", time.Time{}, "", 0); r.Matched != 2 || r.Scanned != 4 {
		t.Fatalf("contains: %+v", r)
	}
	if r := runFilter(evs, MaxLogBytes, "", base.Add(90*time.Second), "", 0); r.Matched != 2 || r.Lines[0].Text != "later line" {
		t.Fatalf("since keeps timed-after and untimed lines: %+v", r)
	}
}

// Pages by skip/next_skip join with no gap and no overlap, also with filters.
func TestPagingNoGapsNoOverlap(t *testing.T) {
	var evs []truenas.LogEvent
	for i := 0; i < 500; i++ {
		tag := "odd"
		if i%2 == 0 {
			tag = "EVEN"
		}
		evs = append(evs, truenas.LogEvent{Data: fmt.Sprintf("%s line %05d %s", tag, i, strings.Repeat("p", 100))})
	}
	for _, level := range []string{"", "error"} {
		for _, contains := range []string{"", "even"} {
			if level == "error" {
				for i := 0; i < len(evs); i += 3 {
					evs[i].Data = "ERROR " + evs[i].Data
				}
			}
			whole := runFilter(evs, 1<<30, contains, time.Time{}, level, 0)
			var got []string // newest page first, as paged back
			skip, pages := 0, 0
			for {
				r := runFilter(evs, 6000, contains, time.Time{}, level, skip)
				pages++
				if len(r.Lines) == 0 {
					t.Fatalf("empty page at skip %d", skip)
				}
				for i := len(r.Lines) - 1; i >= 0; i-- {
					got = append(got, r.Lines[i].Text)
				}
				if !r.Truncated {
					break
				}
				if r.NextSkip != skip+len(r.Lines) {
					t.Fatalf("next_skip %d, skip %d + %d lines", r.NextSkip, skip, len(r.Lines))
				}
				skip = r.NextSkip
			}
			if len(got) != len(whole.Lines) || pages < 2 && len(whole.Lines) > 60 {
				t.Fatalf("level %q contains %q: got %d lines in %d pages, want %d", level, contains, len(got), pages, len(whole.Lines))
			}
			for i, g := range got {
				if w := whole.Lines[len(whole.Lines)-1-i].Text; g != w {
					t.Fatalf("level %q contains %q: line %d differs:\n%s\n%s", level, contains, i, g, w)
				}
			}
		}
	}
}

func TestRawRingStaysBounded(t *testing.T) {
	a := newLogAcc(MaxLogBytes, "", time.Time{}, "", 50)
	for i := 0; i < 30000; i++ {
		a.add(truenas.LogEvent{Data: fmt.Sprintf("line %d", i)})
		if len(a.buf) > 20000 || len(a.delay) > 50 {
			t.Fatalf("buffers grew: %d, %d at line %d", len(a.buf), len(a.delay), i)
		}
	}
	var r AppLogs
	a.finish(&r)
	if !r.Truncated || r.Scanned != 30000 || r.Lines[len(r.Lines)-1].Text != "line 29949" {
		t.Fatalf("%d lines truncated %v last %q", len(r.Lines), r.Truncated, r.Lines[len(r.Lines)-1].Text)
	}
}

// 100,000 lines through the fake, read with a filter and paged.
func TestGetAppLogs100kLines(t *testing.T) {
	old, oldQ := testLogTotal, testLogQuiet
	testLogQuiet = 5 * time.Second
	testLogTotal = 40 * time.Second // 3x for a long read; the race detector is slow
	t.Cleanup(func() { testLogTotal, testLogQuiet = old, oldQ })
	r, s := multiLogsRig(t, nil)
	ls := make([]string, bigLogLines)
	for i := range ls {
		if i%200 == 0 {
			ls[i] = fmt.Sprintf("ERROR request %d failed: password=s3cret", i)
		} else {
			ls[i] = fmt.Sprintf("INFO request %d ok in %dms", i, i%97)
		}
	}
	s.SetLogs("c-jf", ls...)
	cs := r.session(t)
	m := structured(t, call(t, cs, "get_app_logs", map[string]any{"name": "jellyfin", "lines": 100000, "level": "error"}))
	a := m["apps"].([]any)[0].(map[string]any)
	if a["scanned"] != float64(bigLogLines) || a["matched"] != float64(bigLogLines/200) || a["count"] != float64(bigLogLines/200) || a["truncated"] != false {
		t.Fatalf("filtered read: scanned %v matched %v count %v truncated %v", a["scanned"], a["matched"], a["count"], a["truncated"])
	}
	if strings.Contains(fmt.Sprint(m), "s3cret") {
		t.Fatal("leaks a secret")
	}
	m = structured(t, call(t, cs, "get_app_logs", map[string]any{"name": "jellyfin", "lines": 100000, "contains": "request", "skip": 10}))
	a = m["apps"].([]any)[0].(map[string]any)
	if a["scanned"] != float64(bigLogLines) || a["truncated"] != true || a["next_skip"].(float64) <= 10 {
		t.Fatalf("paged read: scanned %v truncated %v next_skip %v", a["scanned"], a["truncated"], a["next_skip"])
	}
}

func TestGetAppLogsInputChecks(t *testing.T) {
	r, _ := multiLogsRig(t, nil)
	cs := r.session(t)
	for _, in := range []map[string]any{
		{"name": "jellyfin", "contains": strings.Repeat("x", 201)},
		{"name": "jellyfin", "since": "yesterday"},
		{"name": "jellyfin", "level": "info"},
		{"name": "jellyfin", "skip": -1},
	} {
		if got := errCode(t, call(t, cs, "get_app_logs", in)); got != "invalid_input" {
			t.Fatalf("%v: %q", in, got)
		}
	}
}

// stubLogs is a LogReader whose AppLogs feeds a few lines and then ends the
// way the test says.
type stubLogs struct {
	LogReader
	res truenas.CollectResult
	err error
	n   int
}

func (s *stubLogs) AppLogs(_ context.Context, _, _ string, _ int, _, _ time.Duration, fn func(truenas.LogEvent)) (truenas.CollectResult, error) {
	for i := 0; i < s.n; i++ {
		fn(truenas.LogEvent{Data: fmt.Sprintf("line %d", i)})
	}
	r := s.res
	r.Events = s.n
	return r, s.err
}

func stubRig(t *testing.T, st *stubLogs) *sdk.ClientSession {
	r, _ := multiLogsRig(t, func(l LogReader) LogReader { st.LogReader = l; return st })
	return r.session(t)
}

// A read that did not end normally says so, with what it read (D35).
func TestGetAppLogsIncompleteStops(t *testing.T) {
	for _, c := range []struct {
		name       string
		st         stubLogs
		incomplete bool
		stop       string
		dropped    float64
	}{
		{"max", stubLogs{res: truenas.CollectResult{Stop: truenas.StopMax}, n: 3}, false, "", 0},
		{"quiet", stubLogs{res: truenas.CollectResult{Stop: truenas.StopQuiet}, n: 3}, false, "", 0},
		{"total, nothing arriving", stubLogs{res: truenas.CollectResult{Stop: truenas.StopTotal}}, false, "", 0},
		{"total while arriving", stubLogs{res: truenas.CollectResult{Stop: truenas.StopTotal}, n: 3}, true, "total_time", 0},
		{"deadline", stubLogs{res: truenas.CollectResult{Stop: truenas.StopCtx}, err: context.DeadlineExceeded, n: 3}, true, "deadline", 0},
		{"cancel", stubLogs{res: truenas.CollectResult{Stop: truenas.StopCtx}, err: context.Canceled, n: 3}, true, "deadline", 0},
		{"link", stubLogs{res: truenas.CollectResult{Stop: truenas.StopEnded, SubErr: truenas.ErrNotConnected}, n: 3}, true, "link", 0},
		{"subscription error", stubLogs{res: truenas.CollectResult{Stop: truenas.StopEnded, SubErr: errors.New("subscription ended: x")}, n: 3}, true, "error", 0},
		{"dropped", stubLogs{res: truenas.CollectResult{Stop: truenas.StopQuiet, Dropped: 7}, n: 3}, true, "", 7},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := c.st
			cs := stubRig(t, &st)
			m := structured(t, call(t, cs, "get_app_logs", map[string]any{"name": "jellyfin"}))
			a := m["apps"].([]any)[0].(map[string]any)
			inc, _ := a["incomplete"].(bool)
			stop, _ := a["stop"].(string)
			dr, _ := a["dropped"].(float64)
			if inc != c.incomplete || stop != c.stop || dr != c.dropped || a["count"] != float64(st.n) {
				t.Fatalf("incomplete %v stop %q dropped %v count %v: %v", inc, stop, dr, a["count"], a)
			}
		})
	}
}

// A consumer that stalls makes the client count the events it had to drop.
func TestAppLogsCountsDroppedEvents(t *testing.T) {
	s := fake.New(fake.Options{Roles: []string{fake.RoleAlertListRead, fake.RoleAppsRead}})
	defer s.Close()
	s.SeedLogApps()
	n := 16384 + 6 // the subscription buffer, a few more
	ls := make([]string, n)
	for i := range ls {
		ls[i] = fmt.Sprintf("line %d", i)
	}
	s.SetLogs("c-jf", ls...)
	c, err := truenas.New(truenas.Config{URL: s.URL(), Username: s.Username(), APIKey: s.APIKey(), Fingerprint: s.Fingerprint(), RequestTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = c.Run(ctx) }()
	for _, _, st := c.Snapshot(); !st.Live(); _, _, st = c.Snapshot() {
		time.Sleep(5 * time.Millisecond)
	}
	release := make(chan struct{})
	time.AfterFunc(stallFor, func() { close(release) })
	first := true
	res, err := c.AppLogs(ctx, "jellyfin", "c-jf", n+10, time.Second, 30*time.Second, func(truenas.LogEvent) {
		if first {
			first = false
			<-release // the first line stalls the consumer
		}
	})
	if err != nil || res.Dropped == 0 {
		t.Fatalf("dropped %d, err %v (stop %s, %d events)", res.Dropped, err, res.Stop, res.Events)
	}
}

func TestGetAppLogsSkipLimits(t *testing.T) {
	r, s := multiLogsRig(t, nil)
	cs := r.session(t)
	// skip must be smaller than lines.
	for _, in := range []map[string]any{
		{"name": "jellyfin", "lines": 100, "skip": 100},
		{"name": "jellyfin", "skip": 500}, // lines default 100
	} {
		if got := errCode(t, call(t, cs, "get_app_logs", in)); got != "invalid_input" {
			t.Fatalf("%v: %q", in, got)
		}
	}
	// The skip windows of one call may hold at most MaxSkipBytes together.
	old := MaxSkipBytes
	MaxSkipBytes = 20000
	t.Cleanup(func() { MaxSkipBytes = old })
	long := strings.Repeat("x", 500)
	ls := make([]string, 200)
	for i := range ls {
		ls[i] = fmt.Sprintf("%s %d", long, i)
	}
	s.SetLogs("c-jf", ls...)
	s.SetLogs("c-gt", ls...)
	res := call(t, cs, "get_app_logs", map[string]any{"names": []string{"jellyfin", "gitea"}, "lines": 1000, "skip": 30})
	if got := errCode(t, res); got != "invalid_input" || !strings.Contains(text(res), "since, contains or level") {
		t.Fatalf("over the byte cap: %s", text(res))
	}
	// Within the cap it reads.
	if r := call(t, cs, "get_app_logs", map[string]any{"name": "jellyfin", "lines": 1000, "skip": 10}); r.IsError {
		t.Fatalf("within the cap: %s", text(r))
	}
}
