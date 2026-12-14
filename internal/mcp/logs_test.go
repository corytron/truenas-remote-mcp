package mcp

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/truenas"
	"github.com/corytron/truenas-remote-mcp/test/fake"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

const logsScopes = "truenas:read truenas:apps:logs offline_access"

func TestCleanLogLine(t *testing.T) {
	long := strings.Repeat("é", 2500)
	for _, c := range []struct{ name, in, want string }{
		{"plain", "hello world", "hello world"},
		{"ansi colour", "\x1b[32mINFO\x1b[0m ready", "INFO ready"},
		{"ansi osc", "a\x1b]0;title\x07b", "ab"},
		{"ansi 2-byte", "a\x1bcb", "ab"},
		{"controls keep tab", "a\tb\x00c\x07d\re\n", "a\tbcde"},
		{"bidi and zero width", "a\u202eb\u200bc", "abc"},
		{"bad utf8", "a\xffb", "a�b"},
		{"password eq", "login password=hunter2 ok", "login password=[redacted] ok"},
		{"password colon quoted", `{"password": "hunter 2", "user": "bob"}`, `{"password": [redacted], "user": "bob"}`},
		{"upper passwd", "PASSWD: s3cr3t", "PASSWD: [redacted]"},
		{"prefixed secret", "CLIENT_SECRET=abc DB_TOKEN=def", "CLIENT_SECRET=[redacted] DB_TOKEN=[redacted]"},
		{"secret with suffix", "AWS_SECRET_ACCESS_KEY=abc", "AWS_SECRET_ACCESS_KEY=[redacted]"},
		{"short keys", "pass=x pwd: y", "pass=[redacted] pwd: [redacted]"},
		{"passed survives", "tests passed: 3", "tests passed: 3"},
		{"private key", "private_" + "key=abc credentials: def", "private_" + "key=[redacted] credentials: [redacted]"}, // split so gitleaks does not flag the fixture
		{"url credentials", "dial postgres://bob:hunter2@db:5432/x", "dial postgres://bob:[redacted]@db:5432/x"},
		{"api key forms", "api_key=1 apikey=2 api-key: 3", "api_key=[redacted] apikey=[redacted] api-key: [redacted]"},
		{"authorization rest of line", "Authorization: Basic dXNlcjpwdw== extra", "Authorization: [redacted]"},
		{"bearer", "sent Bearer abc.def-ghi to server", "sent Bearer [redacted] to server"},
		{"bearer lower", "bearer abc", "bearer [redacted]"},
		{"word alone is kept", "token expired for user", "token expired for user"},
		{"cut at 2000", long, strings.Repeat("é", 2000) + "…"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := CleanLogLine(c.in); got != c.want {
				t.Fatalf("CleanLogLine(%q)\n got %q\nwant %q", c.in, got, c.want)
			}
		})
	}
}

func TestBuildLogLinesCap(t *testing.T) {
	ts := "2026-12-14T11:00:01.5+01:00"
	evs := []truenas.LogEvent{{Data: "a", Timestamp: &ts}, {Data: "b"}}
	ls, tr := buildLogLines(evs)
	if tr || len(ls) != 2 || ls[0].Time != "2026-12-14T10:00:01Z" || ls[1].Time != "" {
		t.Fatalf("small: %+v %v", ls, tr)
	}
	// 40 lines of 2,000 characters = 80,000 bytes: the newest 32 fit in 64 KiB.
	evs = nil
	for i := 0; i < 40; i++ {
		evs = append(evs, truenas.LogEvent{Data: strings.Repeat("x", 1999) + string(rune('a'+i%26))})
	}
	ls, tr = buildLogLines(evs)
	if !tr || len(ls) != 32 || ls[len(ls)-1].Text != evs[39].Data[:1999]+"n" {
		t.Fatalf("capped: %d lines, truncated %v", len(ls), tr)
	}
	if ls[0].Text[1999:] != string(rune('a'+8%26)) {
		t.Fatalf("kept the wrong end: first kept %q", ls[0].Text[1999:])
	}
	total := 0
	for _, l := range ls {
		total += len(l.Text)
	}
	if total > MaxLogBytes {
		t.Fatalf("total %d", total)
	}
}

func logsRig(t *testing.T, self string) (*rig, *fake.Server) {
	t.Helper()
	r, s := updateRig(t, func(o *Options) {
		o.Logs, o.SelfApp = o.Updater.(LogReader), self
		o.LogQuiet, o.LogTotal = 300*time.Millisecond, 5*time.Second
	})
	s.SeedLogApps()
	r.good = r.auth.tokenScope(t, "logs", resource, time.Hour, logsScopes)
	return r, s
}

func TestGetAppLogsListedOnlyWhenEnabled(t *testing.T) {
	off, _ := updateRig(t, nil)
	res, _ := off.session(t).ListTools(context.Background(), nil)
	for _, tl := range res.Tools {
		if tl.Name == "get_app_logs" {
			t.Fatal("get_app_logs listed while disabled")
		}
	}
	on, _ := logsRig(t, "")
	res, err := on.session(t).ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var found *sdk.Tool
	for _, tl := range res.Tools {
		if tl.Name == "get_app_logs" {
			found = tl
		}
	}
	if found == nil || !found.Annotations.ReadOnlyHint || !strings.Contains(found.Description, "untrusted output of other software") {
		t.Fatalf("tool: %+v", found)
	}
	golden(t, "tools_list_logs", res.Tools)
}

func TestGetAppLogsEndToEnd(t *testing.T) {
	r, s := logsRig(t, "")
	cs := r.session(t)
	m := structured(t, call(t, cs, "get_app_logs", map[string]any{"name": "jellyfin"}))
	golden(t, "get_app_logs", m)
	if m["container"] != "jellyfin" || m["count"] != float64(len(fake.DefaultLogLines)) || m["truncated"] != false {
		t.Fatalf("out: %v", m)
	}
	body := text(call(t, cs, "get_app_logs", map[string]any{"name": "jellyfin"}))
	for _, bad := range []string{"hunter2", "abc\"", "\\u001b", "\\u0007"} {
		if strings.Contains(body, bad) {
			t.Fatalf("output leaks %q: %s", bad, body)
		}
	}
	if tails := s.LogSubscribes(); tails[0] != DefaultLogLines {
		t.Fatalf("default tail: %v", tails)
	}
	// Multi-container app with a container named; lines clamped to 500.
	m = structured(t, call(t, cs, "get_app_logs", map[string]any{"name": "nextcloud", "container": "db", "lines": 9999}))
	if m["container"] != "db" {
		t.Fatalf("container: %v", m)
	}
	if tails := s.LogSubscribes(); tails[len(tails)-1] != MaxLogLines {
		t.Fatalf("clamped tail: %v", tails)
	}
	call(t, cs, "get_app_logs", map[string]any{"name": "jellyfin", "lines": 2})
	if tails := s.LogSubscribes(); tails[len(tails)-1] != 2 {
		t.Fatalf("tail 2: %v", tails)
	}
	deadline := time.Now().Add(3 * time.Second)
	for s.LogSubscriptions() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if s.LogSubscriptions() != 0 {
		t.Fatal("subscriptions left open")
	}
}

func TestGetAppLogsErrors(t *testing.T) {
	r, s := logsRig(t, "")
	cs := r.session(t)
	for _, c := range []struct {
		name string
		args map[string]any
		want string
		msg  string
	}{
		{"unknown", map[string]any{"name": "nextclou"}, CodeUnknownApp, ""},
		{"empty name", map[string]any{"name": ""}, CodeUnknownApp, ""},
		{"stopped", map[string]any{"name": "adguard"}, CodeNotRunning, "STOPPED"},
		{"own app by image", map[string]any{"name": "mcp"}, CodeOwnApp, ""},
		{"several containers", map[string]any{"name": "nextcloud"}, CodeChooseContainer, "web, db"},
		{"wrong container", map[string]any{"name": "nextcloud", "container": "cache"}, CodeChooseContainer, "web, db"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := call(t, cs, "get_app_logs", c.args)
			if got := toolErrCode(t, res); got != c.want || !strings.Contains(text(res), c.msg) {
				t.Fatalf("code %s: %s", got, text(res))
			}
		})
	}
	if n := len(s.LogSubscribes()); n != 0 {
		t.Fatalf("%d subscriptions made for refused requests", n)
	}
	// Own app by SELF_APP name, whatever its image.
	r2, _ := logsRig(t, "jellyfin")
	if c := toolErrCode(t, call(t, r2.session(t), "get_app_logs", map[string]any{"name": "jellyfin"})); c != CodeOwnApp {
		t.Fatalf("SELF_APP: %s", c)
	}
	// Scope.
	r.good = r.auth.tokenScope(t, "ro", resource, time.Hour, "truenas:read offline_access")
	if c := toolErrCode(t, call(t, r.session(t), "get_app_logs", map[string]any{"name": "jellyfin"})); c != CodeInsufficientScope {
		t.Fatalf("scope: %s", c)
	}
	if len(s.LogSubscribes()) != 0 {
		t.Fatal("logs read without the scope")
	}
}

func TestParseLogTime(t *testing.T) {
	for _, in := range []string{"2026-12-14 06:36:13.200043+00:00", "2026-12-14 06:36:13+00:00", "2026-12-14T06:36:13.2Z"} {
		got, ok := parseLogTime(in)
		if !ok || got.UTC().Format("15:04:05") != "06:36:13" {
			t.Errorf("parseLogTime(%q) = %v, %v", in, got, ok)
		}
	}
	if _, ok := parseLogTime("None"); ok {
		t.Error("parsed None")
	}
}
