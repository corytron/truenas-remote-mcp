package truenas_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/truenas"
	"github.com/corytron/truenas-remote-mcp/test/fake"
)

func start(t *testing.T, s *fake.Server, mod func(*truenas.Config)) *truenas.Client {
	t.Helper()
	cfg := truenas.Config{
		URL: s.URL(), Username: s.Username(), APIKey: s.APIKey(), Fingerprint: s.Fingerprint(),
		BackoffInitial: 20 * time.Millisecond, BackoffMax: 100 * time.Millisecond,
		StableAfter: time.Hour, RequestTimeout: 2 * time.Second, PingInterval: time.Second,
		MaxFrameBytes: 64 << 10,
	}
	if mod != nil {
		mod(&cfg)
	}
	c, err := truenas.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = c.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return c
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func waitSync(t *testing.T, c *truenas.Client) {
	t.Helper()
	eventually(t, "first sync", func() bool { _, _, st := c.Snapshot(); return st.Synced })
}

func ids(c *truenas.Client) map[string]truenas.Alert {
	as, _, _ := c.Snapshot()
	m := map[string]truenas.Alert{}
	for _, a := range as {
		m[a.ID] = a
	}
	return m
}

func TestLoginResyncAndChurn(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	a1 := s.AddAlertQuietly("UPSBatteryLow", "WARNING", "battery")
	c := start(t, s, nil)
	waitSync(t, c)

	got := ids(c)[a1]
	if got.Klass != "UPSBatteryLow" || got.Level != truenas.LevelWarning || got.Datetime.IsZero() || got.LastOccurrence.IsZero() {
		t.Fatalf("resynced alert wrong: %+v", got)
	}
	if got.Formatted == nil || *got.Formatted != "battery" {
		t.Fatalf("formatted: %v", got.Formatted)
	}
	nextEvent(t, c) // resync

	a2 := s.AddAlert("AppUpdate", "INFO", "updates")
	ev := nextEvent(t, c)
	if ev.Kind != truenas.EventAdded || ev.ID != a2 || ev.Alert == nil || ev.Alert.Klass != "AppUpdate" {
		t.Fatalf("added: %+v", ev)
	}
	s.SetLevel(a2, "CRITICAL")
	if ev = nextEvent(t, c); ev.Kind != truenas.EventChanged || ev.Alert.Level != "CRITICAL" {
		t.Fatalf("changed: %+v", ev)
	}
	s.Dismiss(a2)
	if ev = nextEvent(t, c); ev.Kind != truenas.EventChanged || !ev.Alert.Dismissed {
		t.Fatalf("dismissed: %+v", ev)
	}
	s.Clear(a2)
	if ev = nextEvent(t, c); ev.Kind != truenas.EventRemoved || ev.ID != a2 {
		t.Fatalf("removed: %+v", ev)
	}
	if m := ids(c); len(m) != 1 || m[a1].ID == "" {
		t.Fatalf("mirror after churn: %v", m)
	}
	if st := c.Status(); !st.Connected || st.LastError != "" {
		t.Fatalf("status: %+v", st)
	}
}

func TestReconnectResyncs(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	gone := s.AddAlertQuietly("A", "INFO", "x")
	c := start(t, s, nil)
	waitSync(t, c)

	s.Stop()
	eventually(t, "disconnect seen", func() bool { return !c.Status().Connected })
	s.ClearQuietly(gone)
	fresh := s.AddAlertQuietly("B", "ERROR", "y")
	s.Restart()
	eventually(t, "resync after restart", func() bool {
		m := ids(c)
		_, hasGone := m[gone]
		_, hasFresh := m[fresh]
		return !hasGone && hasFresh
	})
	if st := c.Status(); st.Attempts < 2 {
		t.Fatalf("attempts %d", st.Attempts)
	}
	// Live events still flow after the reconnect.
	n := s.AddAlert("C", "INFO", "z")
	eventually(t, "post-reconnect event", func() bool { _, ok := ids(c)[n]; return ok })

	s.DropConnections()
	s.ClearQuietly(fresh)
	eventually(t, "resync after drop", func() bool { _, ok := ids(c)[fresh]; return !ok })
}

func TestBadKeyBacksOff(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	c := start(t, s, func(cfg *truenas.Config) {
		cfg.APIKey = "1-wrong"
		cfg.BackoffInitial = 40 * time.Millisecond
		cfg.BackoffMax = 160 * time.Millisecond
	})
	eventually(t, "login failures", func() bool { return s.Stats().BadLogins >= 3 })
	st := c.Status()
	if st.Connected || !strings.Contains(st.LastError, "login rejected") {
		t.Fatalf("status: %+v", st)
	}
	if _, _, st := c.Snapshot(); st.Synced {
		t.Fatal("snapshot must not be ready without a login")
	}
	// With 40/80/160 ms (halved by jitter at worst) a tight loop would show
	// hundreds of attempts in this window; backoff keeps it low.
	time.Sleep(300 * time.Millisecond)
	if n := s.Stats().BadLogins; n > 20 {
		t.Fatalf("no backoff: %d logins", n)
	}
	if _, err := c.Apps(context.Background()); !errors.Is(err, truenas.ErrNotConnected) {
		t.Fatalf("Apps while logged out: %v", err)
	}
}

func TestPinMismatchRefused(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	c := start(t, s, func(cfg *truenas.Config) {
		cfg.Fingerprint = strings.Repeat("00", 32)
	})
	eventually(t, "pin failure", func() bool { return strings.Contains(c.Status().LastError, "pin") })
	if s.Stats().Logins+s.Stats().BadLogins != 0 {
		t.Fatal("credentials were sent to an unpinned server")
	}
}

func TestNewValidation(t *testing.T) {
	ok := truenas.Config{URL: "wss://192.0.2.8/api/current", Username: "u", APIKey: "k", Fingerprint: strings.Repeat("ab", 32)}
	if _, err := truenas.New(ok); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*truenas.Config){
		"plain ws":  func(c *truenas.Config) { c.URL = "ws://192.0.2.8/api/current" },
		"short pin": func(c *truenas.Config) { c.Fingerprint = "abcd" },
		"no key":    func(c *truenas.Config) { c.APIKey = "" },
	} {
		cfg := ok
		mod(&cfg)
		if _, err := truenas.New(cfg); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if _, err := truenas.ParseFingerprint(strings.Repeat("AB:", 31) + "AB"); err != nil {
		t.Errorf("colon form: %v", err)
	}
}

func TestAppsUpdateCycle(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	s.SetApp("web", "1.0.0")
	s.SetApp("db", "2.0.0")
	c := start(t, s, nil)
	waitSync(t, c)
	ctx := context.Background()

	byName := func() map[string]truenas.App {
		apps, err := c.Apps(ctx)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]truenas.App{}
		for _, a := range apps {
			m[a.Name] = a
		}
		return m
	}
	if m := byName(); len(m) != 2 || m["web"].UpgradeAvailable || m["web"].Version != "1.0.0" || m["web"].State != "RUNNING" {
		t.Fatalf("initial: %+v", m)
	}
	s.OfferUpdate("web", "1.1.0")
	s.OfferImageUpdate("db")
	m := byName()
	if !m["web"].UpgradeAvailable || m["web"].LatestVersion == nil || *m["web"].LatestVersion != "1.1.0" {
		t.Fatalf("offered: %+v", m["web"])
	}
	if m["db"].UpgradeAvailable || !m["db"].ImageUpdatesAvailable {
		t.Fatalf("image only: %+v", m["db"])
	}
	s.ApplyUpdate("web")
	if m = byName(); m["web"].UpgradeAvailable || m["web"].Version != "1.1.0" || m["web"].LatestVersion != nil {
		t.Fatalf("applied: %+v", m["web"])
	}
}

func TestRestrictedRoles(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	s.SetApp("web", "1")
	s.SetRoles(fake.RoleAlertListRead) // no APPS_READ
	c := start(t, s, nil)
	waitSync(t, c)
	_, err := c.Apps(context.Background())
	var re *truenas.RPCError
	if !errors.As(err, &re) || !strings.Contains(re.Message, "authorized") {
		t.Fatalf("want a not-authorized RPC error, got %v", err)
	}
	if d := s.Stats().Denied; len(d) != 1 || d[0] != "app.query" {
		t.Fatalf("denied: %v", d)
	}
	// The connection survives a refused call.
	if !c.Status().Connected {
		t.Fatal("refused call dropped the session")
	}

	// A key that lacks ALERT_LIST_READ never syncs, and keeps backing off.
	s2 := fake.New(fake.Options{Roles: []string{fake.RoleAppsRead}})
	defer s2.Close()
	c2 := start(t, s2, nil)
	eventually(t, "denied alert.list", func() bool { return len(s2.Stats().Denied) >= 2 })
	if _, _, st := c2.Snapshot(); st.Synced {
		t.Fatal("must not report synced without alert.list")
	}
}

func recovers(t *testing.T, s *fake.Server, c *truenas.Client, poison func()) {
	t.Helper()
	waitSync(t, c)
	before := s.Stats().Logins
	poison()
	eventually(t, "reconnect", func() bool { return s.Stats().Logins > before })
	n := s.AddAlert("After", "INFO", "ok")
	eventually(t, "alive after bad frame", func() bool { _, ok := ids(c)[n]; return ok })
}

func TestGarbageFrameReconnects(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	c := start(t, s, nil)
	recovers(t, s, c, func() { s.SendRaw([]byte("\x00not json{")) })
}

func TestOversizedFrameReconnects(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	c := start(t, s, nil) // limit 64 KiB
	recovers(t, s, c, func() { s.SendRaw(bytes.Repeat([]byte("a"), 200<<10)) })
}

func TestSlowResponseTimesOutAndRecovers(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	s.SetApp("web", "1")
	c := start(t, s, func(cfg *truenas.Config) { cfg.RequestTimeout = 300 * time.Millisecond })
	waitSync(t, c)
	s.SetLatency(time.Second)
	if _, err := c.Apps(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want deadline, got %v", err)
	}
	s.SetLatency(0)
	time.Sleep(1100 * time.Millisecond) // let the late reply arrive and be discarded
	if apps, err := c.Apps(context.Background()); err != nil || len(apps) != 1 {
		t.Fatalf("after slow call: %v %v", apps, err)
	}
}

func TestDateForms(t *testing.T) {
	var a truenas.Alert
	in := `{"id":"x","datetime":{"$date":1765540800000},"last_occurrence":1765540800000,"level":"INFO"}`
	if err := jsonUnmarshal(in, &a); err != nil {
		t.Fatal(err)
	}
	if a.Datetime.UnixMilli() != 1765540800000 || a.LastOccurrence.UnixMilli() != 1765540800000 {
		t.Fatalf("%v %v", a.Datetime, a.LastOccurrence)
	}
	if err := jsonUnmarshal(`{"datetime":{"nope":1}}`, &a); err == nil {
		t.Fatal("want error")
	}
}

func jsonUnmarshal(s string, v any) error { return json.Unmarshal([]byte(s), v) }

func TestSnapshotStateTracksConnection(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	s.AddAlertQuietly("A", "INFO", "x")
	c := start(t, s, nil)
	eventually(t, "live", func() bool { _, _, st := c.Snapshot(); return st.Live() })
	_, _, st := c.Snapshot()
	if st.LastSync.IsZero() {
		t.Fatal("LastSync unset")
	}
	s.Stop()
	eventually(t, "marked stale", func() bool { _, _, st := c.Snapshot(); return st.Synced && !st.Connected })
	as, _, st := c.Snapshot()
	if len(as) != 1 || st.Live() {
		t.Fatalf("stale snapshot must keep alerts but not claim live: %d %+v", len(as), st)
	}
	s.Restart()
	eventually(t, "live again", func() bool { _, _, st := c.Snapshot(); return st.Live() })
}

func TestEventsDuringInitialList(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	keep := s.AddAlertQuietly("Keep", "INFO", "keep")
	gone := s.AddAlertQuietly("Gone", "INFO", "gone")
	var racing, transient string
	// Runs after the subscribe reply, before the alert.list reply.
	s.BeforeList(func() {
		racing = s.AddAlert("Racing", "INFO", "r")       // the list returns it too
		s.SetLevel(racing, "CRITICAL")                   // ...already at the new level
		transient = s.AddAlert("Transient", "INFO", "t") // added, then removed
		s.Clear(transient)
		s.Clear(gone) // removed before the list
	})
	c := start(t, s, nil)
	if ev := nextEvent(t, c); ev.Kind != truenas.EventResync {
		t.Fatalf("first event %+v, want resync", ev)
	}
	as, gen, st := c.Snapshot()
	got := map[string]truenas.Alert{}
	for _, a := range as {
		got[a.ID] = a
	}
	if len(got) != 2 || got[keep].ID == "" || got[racing].Level != truenas.LevelCritical {
		t.Fatalf("mirror: %+v", got)
	}
	if _, ok := got[gone]; ok {
		t.Fatal("alert removed before the list is still mirrored")
	}
	if _, ok := got[transient]; ok {
		t.Fatal("alert added and removed during the list is mirrored")
	}
	if gen != 1 || !st.Live() {
		t.Fatalf("gen %d state %+v", gen, st)
	}
	// Replayed events are folded into the resync, not emitted again.
	if n := len(c.Events()); n != 0 {
		t.Fatalf("%d stray events after the resync", n)
	}
}

// nextEvent receives one event or fails after a bounded wait.
func nextEvent(t *testing.T, c *truenas.Client) truenas.Event {
	t.Helper()
	select {
	case ev := <-c.Events():
		return ev
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for an event")
		return truenas.Event{}
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// Empty fingerprint: the client logs the certificate fingerprint at WARN,
// retries, and never opens a WebSocket or sends credentials.
func TestEmptyFingerprintShowsCertAndNeverAuthenticates(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	var buf syncBuf
	c := start(t, s, func(cfg *truenas.Config) {
		cfg.Fingerprint = ""
		cfg.ProbeInterval = 30 * time.Millisecond
		cfg.Logger = slog.New(slog.NewJSONHandler(&buf, nil))
	})
	raw := strings.ToUpper(strings.ReplaceAll(s.Fingerprint(), ":", ""))
	var p []string
	for i := 0; i < len(raw); i += 2 {
		p = append(p, raw[i:i+2])
	}
	want := strings.Join(p, ":")
	eventually(t, "fingerprint log", func() bool { return strings.Count(buf.String(), "NAS certificate SHA-256 is "+want) >= 2 })
	out := buf.String()
	if !strings.Contains(out, `"level":"WARN"`) || !strings.Contains(out, "TRUENAS_MCP_NAS_FINGERPRINT") || !strings.Contains(out, `"subject"`) || !strings.Contains(out, `"expires"`) {
		t.Errorf("log: %s", out)
	}
	if st := s.Stats(); st.Logins+st.BadLogins != 0 || st.Connections != 0 || st.Subscribes != 0 {
		t.Errorf("client talked to the NAS: %+v", st)
	}
	if st := c.Status(); st.Connected || !strings.Contains(st.LastError, "FINGERPRINT") {
		t.Errorf("status: %+v", st)
	}
	if _, _, st := c.Snapshot(); st.Live() {
		t.Error("snapshot live without a pin")
	}
}

// A read whose link drops mid-call waits for the reconnect and is asked once
// more (D35).
func TestReadRetriesAfterLinkDrop(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	s.SetApp("nextcloud", "1.0.0")
	c := start(t, s, nil)
	waitSync(t, c)
	s.SetLatency(400 * time.Millisecond)
	go func() {
		time.Sleep(150 * time.Millisecond)
		s.DropConnections()
	}()
	apps, err := c.Apps(context.Background())
	if err != nil || len(apps) != 1 {
		t.Fatalf("read after a drop: %v %v", apps, err)
	}
}

// Without a reconnect inside the context, the read fails with the drop error.
func TestReadRetryRespectsContext(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	c := start(t, s, nil)
	waitSync(t, c)
	s.SetLatency(300 * time.Millisecond)
	go func() {
		time.Sleep(100 * time.Millisecond)
		s.Stop()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	_, err := c.Apps(ctx)
	if err == nil || !errors.Is(err, truenas.ErrNotConnected) && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
}

// last_sync means "the mirror was last confirmed current": a successful ping
// moves it forward with no alert traffic (D35).
func TestLastSyncAdvancesOnPing(t *testing.T) {
	s := fake.New(fake.Options{})
	defer s.Close()
	c := start(t, s, func(cfg *truenas.Config) { cfg.PingInterval = 50 * time.Millisecond })
	waitSync(t, c)
	_, _, st := c.Snapshot()
	first := st.LastSync
	eventually(t, "ping moves last_sync", func() bool { _, _, st := c.Snapshot(); return st.LastSync.After(first) })
	// An applied alert event moves it too.
	_, _, st = c.Snapshot()
	prev := st.LastSync
	time.Sleep(5 * time.Millisecond)
	s.AddAlert("X", "INFO", "y")
	eventually(t, "event moves last_sync", func() bool { _, _, st := c.Snapshot(); return st.LastSync.After(prev) })
}
