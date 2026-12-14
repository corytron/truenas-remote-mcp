package changes

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/truenas"
)

var testKey = []byte("0123456789abcdef0123456789abcdef")

type trace struct {
	Name  string `json:"name"`
	Steps []struct {
		Input   Input   `json:"input"`
		Entries []Entry `json:"entries"`
	} `json:"steps"`
}

func loadTraces(t testing.TB) []trace {
	files, err := filepath.Glob("testdata/traces/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no traces: %v", err)
	}
	var out []trace
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var tr trace
		if err := json.Unmarshal(b, &tr); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		out = append(out, tr)
	}
	return out
}

func norm(e []Entry) []Entry {
	if e == nil {
		return []Entry{}
	}
	return e
}

func openAt(t testing.TB, path string) *Store {
	s, err := Open(path, testKey, Options{NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Fixture replay through the pure function.
func TestFixtureTracesStep(t *testing.T) {
	for _, tr := range loadTraces(t) {
		var st State
		for i, step := range tr.Steps {
			var got []Entry
			st, got = Step(st, step.Input)
			if !reflect.DeepEqual(norm(got), norm(step.Entries)) {
				t.Fatalf("%s step %d:\n got %+v\nwant %+v", tr.Name, i, got, step.Entries)
			}
		}
	}
}

// Same traces through the store, closing and reopening between every step:
// nothing lost, nothing duplicated.
func TestFixtureTracesStoreRestartEveryStep(t *testing.T) {
	for _, tr := range loadTraces(t) {
		path := filepath.Join(t.TempDir(), "c.db")
		var all []Entry
		for i, step := range tr.Steps {
			s := openAt(t, path)
			got, err := s.Apply(step.Input)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(norm(got), norm(step.Entries)) {
				t.Fatalf("%s step %d: got %+v want %+v", tr.Name, i, got, step.Entries)
			}
			all = append(all, got...)
			s.Close()
		}
		_ = all
	}
}

func TestTableKinds(t *testing.T) {
	a := func(id, lvl string) Alert { return Alert{ID: id, Level: lvl, Klass: "X"} }
	u := func(v string) Update { return Update{Name: "app", Kind: "upgrade", Version: v} }
	base := State{}
	base, _ = Step(base, Input{At: 1, Live: true, UpdatesOK: true, Alerts: []Alert{a("x", "INFO")}, Updates: []Update{u("1")}})
	cases := []struct {
		name string
		in   Input
		kind []string
	}{
		{"new", Input{Live: true, Alerts: []Alert{a("x", "INFO"), a("y", "INFO")}}, []string{AlertNew}},
		{"cleared", Input{Live: true}, []string{AlertCleared}},
		{"level", Input{Live: true, Alerts: []Alert{a("x", "ERROR")}}, []string{AlertLevelChanged}},
		{"dismissed becomes cleared", Input{Live: true, Alerts: []Alert{{ID: "x", Level: "INFO", Klass: "X", Dismissed: true}}}, []string{AlertCleared}},
		{"appupdate klass ignored", Input{Live: true, Alerts: []Alert{a("x", "INFO"), {ID: "z", Level: "INFO", Klass: KlassAppUpdate}}}, nil},
		{"update new", Input{Live: true, UpdatesOK: true, Alerts: []Alert{a("x", "INFO")}, Updates: []Update{u("1"), {Name: "b", Kind: "image"}}}, []string{UpdateNew}},
		{"update version bump", Input{Live: true, UpdatesOK: true, Alerts: []Alert{a("x", "INFO")}, Updates: []Update{u("2")}}, []string{UpdateResolved, UpdateNew}},
		{"update resolved", Input{Live: true, UpdatesOK: true, Alerts: []Alert{a("x", "INFO")}}, []string{UpdateResolved}},
		{"query failed keeps updates", Input{Live: true, Alerts: []Alert{a("x", "INFO")}}, nil},
		{"unreachable", Input{Live: false, Down: true}, []string{NASUnreachable}},
		{"starting (not down)", Input{Live: false}, nil},
	}
	for _, c := range cases {
		_, got := Step(base, c.in)
		var kinds []string
		for _, e := range got {
			kinds = append(kinds, e.Kind)
		}
		if !reflect.DeepEqual(kinds, c.kind) {
			t.Errorf("%s: got %v want %v", c.name, kinds, c.kind)
		}
	}
	// Step must not mutate its argument.
	before := base.Clone()
	Step(base, Input{Live: true, Alerts: []Alert{a("q", "INFO")}})
	if !base.Equal(before) {
		t.Fatal("Step mutated its input state")
	}
}

func TestCursorBaselineAndTamper(t *testing.T) {
	s := openAt(t, filepath.Join(t.TempDir(), "c.db"))
	defer s.Close()
	s.Apply(Input{At: 1, Live: true})
	s.Apply(Input{At: 2, Live: true, Alerts: []Alert{{ID: "a", Level: "INFO", Klass: "X"}}})
	r0, err := s.Changes("")
	if err != nil || r0.Baseline == nil || r0.Reset || len(r0.Baseline.Alerts) != 1 || len(r0.Entries) != 0 {
		t.Fatalf("baseline: %+v %v", r0, err)
	}
	s.Apply(Input{At: 3, Live: true})
	r1, err := s.Changes(r0.Cursor)
	if err != nil || len(r1.Entries) != 1 || r1.Entries[0].Kind != AlertCleared || r1.Baseline != nil {
		t.Fatalf("delta: %+v %v", r1, err)
	}
	if r2, _ := s.Changes(r1.Cursor); len(r2.Entries) != 0 || r2.Cursor != r1.Cursor {
		t.Fatalf("redelivery: %+v", r2)
	}
	// Tamper: flip each character in turn.
	for i := range r1.Cursor {
		b := []byte(r1.Cursor)
		b[i] ^= 1
		if _, err := s.Changes(string(b)); err == nil {
			t.Fatalf("tampered cursor accepted (byte %d)", i)
		}
	}
	for _, bad := range []string{"x", strings.Repeat("A", 80), "!!"} {
		if _, err := s.Changes(bad); err != ErrBadCursor {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	// A key mismatch is a tamper too.
	s2, _ := Open(filepath.Join(t.TempDir(), "k.db"), []byte("another-key-another-key"), Options{NoSync: true})
	defer s2.Close()
	if _, err := s2.Changes(r1.Cursor); err != ErrBadCursor {
		t.Fatalf("foreign key: %v", err)
	}
}

func TestWipedStoreResets(t *testing.T) {
	dir := t.TempDir()
	s := openAt(t, filepath.Join(dir, "a.db"))
	s.Apply(Input{At: 1, Live: true})
	s.Apply(Input{At: 2, Live: false})
	r, _ := s.Changes("")
	s.Close()
	s = openAt(t, filepath.Join(dir, "b.db")) // wiped: new epoch
	defer s.Close()
	got, err := s.Changes(r.Cursor)
	if err != nil || !got.Reset || got.Baseline == nil {
		t.Fatalf("want reset: %+v %v", got, err)
	}
}

func TestRetentionReset(t *testing.T) {
	s := openAt(t, filepath.Join(t.TempDir(), "c.db"))
	defer s.Close()
	day := int64(86400)
	s.Apply(Input{At: 0, Live: true})
	old, _ := s.Changes("")
	s.Apply(Input{At: 1 * day, Live: false, Down: true}) // seq 1
	mid, _ := s.Changes("")
	s.Apply(Input{At: 2 * day, Live: true}) // seq 2
	// Time advances one day per apply (the clamp), 31 days in all.
	for d := int64(3); d <= 33; d++ {
		s.Apply(Input{At: d * day, Live: true})
	}
	s.Apply(Input{At: 34 * day, Live: false, Down: true}) // seq 3
	for name, cur := range map[string]string{"old": old.Cursor, "mid": mid.Cursor} {
		r, err := s.Changes(cur)
		if err != nil || !r.Reset || r.Baseline == nil || r.Baseline.Reachable {
			t.Fatalf("%s: want reset: %+v %v", name, r, err)
		}
	}
	r, _ := s.Changes("")
	if r2, err := s.Changes(r.Cursor); err != nil || r2.Reset {
		t.Fatalf("current cursor: %+v %v", r2, err)
	}
}

func TestClockJumps(t *testing.T) {
	day := int64(86400)
	s := openAt(t, filepath.Join(t.TempDir(), "c.db"))
	defer s.Close()
	s.Apply(Input{At: 100 * day, Live: true})
	start, _ := s.Changes("")
	s.Apply(Input{At: 100*day + 10, Live: false, Down: true}) // seq 1
	// Forward jump of a year: journal must survive, entry time clamped.
	es, _ := s.Apply(Input{At: 465 * day, Live: true}) // nas_reachable
	if len(es) != 1 || es[0].At != 101*day+10 {
		t.Fatalf("forward jump not clamped: %+v", es)
	}
	if r, err := s.Changes(start.Cursor); err != nil || r.Reset || len(r.Entries) != 2 {
		t.Fatalf("journal lost on forward jump: %+v %v", r, err)
	}
	// Backward jump: time never goes back, nothing pruned, mark holds.
	es, _ = s.Apply(Input{At: 5 * day, Live: false, Down: true})
	if len(es) != 1 || es[0].At != 101*day+10 {
		t.Fatalf("backward jump: %+v", es)
	}
	if r, err := s.Changes(start.Cursor); err != nil || r.Reset || len(r.Entries) != 3 {
		t.Fatalf("journal after backward jump: %+v %v", r, err)
	}
}

func FuzzDecodeCursor(f *testing.F) {
	good := encodeCursor(testKey, 7, 9)
	f.Add(good)
	f.Add("")
	f.Add(good[:len(good)-1])
	f.Fuzz(func(t *testing.T, s string) {
		e, q, err := decodeCursor(testKey, s)
		if err == nil && encodeCursor(testKey, e, q) != s {
			t.Fatalf("accepted a cursor that is not canonical: %q", s)
		}
	})
}

// genTimeline builds a random input sequence from a seeded source.
func genTimeline(r *rand.Rand, n int) []Input {
	ids := []string{"a", "b", "c", "d"}
	lvls := []string{"INFO", "WARNING", "CRITICAL"}
	apps := []string{"app1", "app2"}
	var out []Input
	at := int64(1000)
	for range n {
		at += int64(r.IntN(3600))
		in := Input{At: at, Live: r.IntN(5) != 0}
		in.Down = !in.Live && r.IntN(4) != 0
		for _, id := range ids {
			if r.IntN(2) == 0 {
				continue
			}
			klass := "X"
			if r.IntN(8) == 0 {
				klass = KlassAppUpdate
			}
			in.Alerts = append(in.Alerts, Alert{ID: id, Level: lvls[r.IntN(3)], Klass: klass, Dismissed: r.IntN(6) == 0})
		}
		if r.IntN(4) != 0 {
			in.UpdatesOK = true
			for _, a := range apps {
				if r.IntN(2) == 0 {
					in.Updates = append(in.Updates, Update{Name: a, Kind: "upgrade", Version: fmt.Sprint(r.IntN(3))})
				}
			}
		}
		out = append(out, in)
	}
	return out
}

// model is an independent statement of the §6 semantics: it tracks only the
// effective live view straight from the inputs, never calling Step.
type model struct {
	alerts  map[string]string
	updates map[string]Update
	unreach bool
}

func newModel() *model { return &model{alerts: map[string]string{}, updates: map[string]Update{}} }

func (m *model) observe(in Input) {
	if !in.Live {
		if in.Down {
			m.unreach = true
		}
		return
	}
	m.unreach = false
	m.alerts = map[string]string{}
	for _, a := range in.Alerts {
		if a.Dismissed || a.Klass == KlassAppUpdate {
			delete(m.alerts, a.ID)
		} else {
			m.alerts[a.ID] = a.Level
		}
	}
	if in.UpdatesOK {
		m.updates = map[string]Update{}
		for _, u := range in.Updates {
			m.updates[u.Key()] = u
		}
	}
}

func (m *model) baseline() Baseline {
	return *baselineOf(State{Unreachable: m.unreach, Alerts: m.alerts, Updates: m.updates})
}

func sameView(a, b Baseline) bool {
	return reflect.DeepEqual(a.Alerts, b.Alerts) && reflect.DeepEqual(a.Updates, b.Updates) && a.Reachable == b.Reachable
}

// Property test: 10k seeded timelines. For a baseline taken at every seq
// (including before the first sync), baseline + the journal after it must
// equal the independent model's live view, for alerts, updates and
// reachability; seq is gap-free; flapping alerts alternate.
func TestPropertyInvariants(t *testing.T) {
	r := rand.New(rand.NewPCG(42, 4))
	for tl := range 10000 {
		ins := genTimeline(r, 5+r.IntN(25))
		var st State
		m := newModel()
		var journal []Entry
		type snap struct {
			b   Baseline
			seq uint64
		}
		snaps := []snap{{m.baseline(), 0}}
		for i, in := range ins {
			prev := st
			var es []Entry
			st, es = Step(st, in)
			if st2, es2 := Step(prev, in); !st2.Equal(st) || !reflect.DeepEqual(es, es2) {
				t.Fatalf("tl %d step %d: not deterministic", tl, i)
			}
			for k, e := range es {
				if e.Seq != prev.Seq+uint64(k)+1 {
					t.Fatalf("tl %d step %d: seq %d", tl, i, e.Seq)
				}
			}
			journal = append(journal, es...)
			m.observe(in)
			if got := *baselineOf(st); !sameView(got, m.baseline()) {
				t.Fatalf("tl %d step %d: state != model\n got %+v\nwant %+v", tl, i, got, m.baseline())
			}
			snaps = append(snaps, snap{*baselineOf(st), st.Seq})
		}
		want := m.baseline()
		for _, sn := range snaps {
			var after []Entry
			for _, e := range journal {
				if e.Seq > sn.seq {
					after = append(after, e)
				}
			}
			if got := Reconstruct(sn.b, after); !sameView(got, want) {
				t.Fatalf("tl %d: baseline@%d + journal != live\n got %+v\nwant %+v", tl, sn.seq, got, want)
			}
		}
		last := map[string]string{}
		for _, e := range journal {
			if e.Kind != AlertNew && e.Kind != AlertCleared {
				continue
			}
			if last[e.ID] == e.Kind {
				t.Fatalf("tl %d: duplicate %s for %s", tl, e.Kind, e.ID)
			}
			last[e.ID] = e.Kind
		}
	}
}

var errCrash = errors.New("simulated crash")

// Restart before every step, and a crash (aborted transaction) before some:
// the stored journal equals the pure run's, nothing lost, nothing doubled,
// and a cursor chain delivers every entry once.
func TestRestartAndCrashAnywhere(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 7))
	for tl := range 40 {
		ins := genTimeline(r, 20)
		var st State
		var want []Entry
		for _, in := range ins {
			var es []Entry
			st, es = Step(st, in)
			want = append(want, es...)
		}
		path := filepath.Join(t.TempDir(), "c.db")
		s := openAt(t, path)
		cursor := s.cursorAt(0)
		var chain []Entry
		s.Close()
		for i, in := range ins {
			s = openAt(t, path) // restart
			if r.IntN(3) == 0 {
				s.crash = func() error { return errCrash }
				if _, err := s.Apply(in); !errors.Is(err, errCrash) {
					t.Fatalf("tl %d: crash apply: %v", tl, err)
				}
				s.Close()
				s = openAt(t, path) // restart after the crash
			}
			if _, err := s.Apply(in); err != nil {
				t.Fatal(err)
			}
			if i%4 == 0 {
				res, err := s.Changes(cursor)
				if err != nil || res.Reset {
					t.Fatalf("tl %d: %v %+v", tl, err, res)
				}
				chain = append(chain, res.Entries...)
				cursor = res.Cursor
			}
			s.Close()
		}
		s = openAt(t, path)
		res, err := s.Changes(cursor)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, res.Entries...)
		full, _ := s.Changes(s.cursorAt(0))
		s.Close()
		if !reflect.DeepEqual(norm(full.Entries), norm(want)) {
			t.Fatalf("tl %d: journal differs from pure run\n got %+v\nwant %+v", tl, full.Entries, want)
		}
		if !reflect.DeepEqual(norm(chain), norm(want)) {
			t.Fatalf("tl %d: cursor chain lost or duplicated entries", tl)
		}
	}
}

// TestGoldenRandomTrace replays testdata/traces/random_seed42.json, a long
// seeded timeline the GPU port must reproduce. Regenerate deliberately with
// UPDATE_GOLDEN=1 go test ./internal/changes -run Golden.
func TestGoldenRandomTrace(t *testing.T) {
	const path = "testdata/golden/random_seed42.json"
	r := rand.New(rand.NewPCG(42, 42))
	ins := genTimeline(r, 200)
	var tr trace
	tr.Name = "random_seed42"
	var st State
	for _, in := range ins {
		var es []Entry
		st, es = Step(st, in)
		tr.Steps = append(tr.Steps, struct {
			Input   Input   `json:"input"`
			Entries []Entry `json:"entries"`
		}{in, norm(es)})
	}
	b, _ := json.Marshal(tr)
	if os.Getenv("UPDATE_GOLDEN") != "" {
		os.MkdirAll("testdata/golden", 0o755)
		if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var wt trace
	if err := json.Unmarshal(want, &wt); err != nil {
		t.Fatal(err)
	}
	var s2 State
	for i, step := range wt.Steps {
		var es []Entry
		s2, es = Step(s2, step.Input)
		if !reflect.DeepEqual(norm(es), norm(step.Entries)) {
			t.Fatalf("golden step %d differs", i)
		}
	}
}

// TestGPUTraces replays the sample of traces the GPU Monte Carlo
// (gpu-toolkit changesim --emit-traces) produced from its torch port of Step.
func TestGPUTraces(t *testing.T) {
	n, bad, err := ReplayDir("testdata/gpu")
	if err != nil {
		t.Fatal(err)
	}
	if n < 50 {
		t.Fatalf("only %d GPU traces", n)
	}
	for _, m := range bad {
		t.Error(m)
	}
}

// genFactTimeline builds random fact observations over a small universe, with
// random live/not-live steps and random subsets of sources named.
func genFactTimeline(r *rand.Rand, n int) []Input {
	srcs := []string{"pool", "snapshot_task", "system", "certificate", "app"}
	subs := []string{"tank", "apps"}
	facts := []string{"status", "capacity"}
	vals := []string{"a", "b", "c"}
	var out []Input
	at := int64(1000)
	for range n {
		at += int64(r.IntN(3600))
		in := Input{At: at, Live: r.IntN(5) != 0}
		for _, s := range srcs {
			if r.IntN(2) == 0 {
				continue
			}
			in.FactSources = append(in.FactSources, s)
			for _, sub := range subs {
				for _, fa := range facts {
					if r.IntN(2) == 0 {
						in.Facts = append(in.Facts, Fact{Type: s, Subject: sub, Fact: fa, Value: vals[r.IntN(3)]})
					}
				}
			}
		}
		out = append(out, in)
	}
	return out
}

// Invariant with facts: baseline@any seq + journal after it = the live fact
// view, which the model computes straight from the inputs.
func TestFactInvariants(t *testing.T) {
	r := rand.New(rand.NewPCG(31, 64))
	for tl := range 3000 {
		var st State
		live := map[string]Fact{}
		var journal []Entry
		type snap struct {
			b   Baseline
			seq uint64
		}
		snaps := []snap{{*baselineOf(State{}), 0}}
		for i, in := range genFactTimeline(r, 5+r.IntN(20)) {
			var es []Entry
			st, es = Step(st, in)
			journal = append(journal, es...)
			if in.Live {
				named := map[string]bool{}
				for _, s := range in.FactSources {
					named[s] = true
				}
				for k, f := range live {
					if named[f.Type] {
						delete(live, k)
					}
				}
				for _, f := range in.Facts {
					if named[f.Type] {
						live[f.Key()] = f
					}
				}
			}
			want := *baselineOf(State{Facts: live})
			if got := *baselineOf(st); !reflect.DeepEqual(got.Health, want.Health) {
				t.Fatalf("tl %d step %d: state facts != model\n got %+v\nwant %+v", tl, i, got.Health, want.Health)
			}
			snaps = append(snaps, snap{*baselineOf(st), st.Seq})
		}
		want := *baselineOf(State{Facts: live})
		for _, sn := range snaps {
			var after []Entry
			for _, e := range journal {
				if e.Seq > sn.seq {
					after = append(after, e)
				}
			}
			if got := Reconstruct(sn.b, after); !reflect.DeepEqual(got.Health, want.Health) {
				t.Fatalf("tl %d: baseline@%d + journal != live\n got %+v\nwant %+v", tl, sn.seq, got.Health, want.Health)
			}
		}
	}
}

func TestFactRuleDetails(t *testing.T) {
	in := Input{At: 5, Live: true, FactSources: []string{"app"}, Facts: []Fact{
		{Type: "app", Subject: "nextcloud", Fact: "state", Value: "RUNNING"},
		{Type: "app", Subject: "nextcloud", Fact: "state", Value: "STOPPED"}, // last wins
		{Type: "pool", Subject: "tank", Fact: "status", Value: "ONLINE"},     // source not named
		{Type: "app", Subject: "empty", Fact: "state", Value: ""},            // empty = absent
	}}
	st, es := Step(State{}, in)
	if len(es) != 1 || es[0].Kind != HealthChanged || es[0].Value != "STOPPED" || es[0].PrevValue != "" || es[0].FactType != "app" {
		t.Fatalf("got %+v", es)
	}
	if len(st.Facts) != 1 {
		t.Fatalf("facts %+v", st.Facts)
	}
	// Not live: facts ignored.
	st2, es := Step(st, Input{At: 6, Live: false, Down: true, FactSources: []string{"app"}})
	if len(es) != 1 || es[0].Kind != NASUnreachable || len(st2.Facts) != 1 {
		t.Fatalf("not live: %+v %+v", es, st2.Facts)
	}
	// Unchanged: nothing.
	if _, es := Step(st, Input{At: 7, Live: true, FactSources: []string{"app"}, Facts: []Fact{{Type: "app", Subject: "nextcloud", Fact: "state", Value: "STOPPED"}}}); len(es) != 0 {
		t.Fatalf("unchanged emitted %+v", es)
	}
	// First sync journals everything, and a restart through the store keeps facts.
	s := openAt(t, filepath.Join(t.TempDir(), "c.db"))
	defer s.Close()
	if es, err := s.Apply(in); err != nil || len(es) != 1 {
		t.Fatalf("%v %+v", err, es)
	}
	if es, _ := s.Apply(Input{At: 8, Live: true, FactSources: []string{"app"}, Facts: []Fact{{Type: "app", Subject: "nextcloud", Fact: "state", Value: "STOPPED"}}}); len(es) != 0 {
		t.Fatalf("re-announced %+v", es)
	}
	res, _ := s.Changes("")
	if len(res.Baseline.Health) != 1 || res.Baseline.Health[0].Value != "STOPPED" {
		t.Fatalf("baseline %+v", res.Baseline.Health)
	}
}

func TestBuildInputFacts(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	st := truenas.State{Synced: true, Connected: true}
	if !st.Live() {
		t.Skip("cannot build a live State")
	}
	end := truenas.Date{Time: time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)}
	nv := &struct {
		Version string `json:"version"`
	}{"26.04.1"}
	h := &HealthReads{
		PoolsOK: true, Pools: []truenas.Pool{
			{Name: "tank", Status: "ONLINE", Size: 100, Allocated: 90, Scan: &truenas.Scan{Function: "SCRUB", State: "FINISHED", EndTime: end, Errors: 2}},
			{Name: "apps", Status: "ONLINE", Size: 100, Allocated: 80},
			{Name: "cold", Status: "ONLINE", Size: 100, Allocated: 79, Scan: &truenas.Scan{Function: "SCRUB", State: "RUNNING", EndTime: end}},
		},
		TasksOK: true, Tasks: []truenas.SnapshotTask{{ID: 3, Dataset: "tank/data", State: &truenas.SnapshotTaskState{State: "ERROR"}}, {ID: 4, Dataset: "tank/x"}},
		SystemOK: true, Reboot: truenas.RebootInfo{Reasons: []truenas.RebootReason{{Code: "X"}}},
		CertsOK: true, Certs: []truenas.Certificate{
			{Name: "a", Until: "Mon Jan  4 00:00:00 2027"}, {Name: "b", Until: "Mon Mar  1 00:00:00 2027"},
			{Name: "c", Until: "Mon Jan  4 00:00:00 2021"}, {Name: "d", Until: "junk"}, {Name: "e", Until: "junk", Expired: true},
		},
	}
	h.Update.Status = &struct {
		CurrentVersion *struct {
			Train string `json:"train"`
		} `json:"current_version"`
		NewVersion *struct {
			Version string `json:"version"`
		} `json:"new_version"`
	}{NewVersion: nv}
	in := BuildInput(now, false, nil, st, []truenas.App{{Name: "nextcloud", State: "RUNNING"}}, true, h)
	got := map[string]string{}
	for _, f := range in.Facts {
		got[f.Type+"/"+f.Subject+"/"+f.Fact] = f.Value
	}
	want := map[string]string{
		"app/nextcloud/state": "RUNNING",
		"pool/tank/status":    "ONLINE", "pool/tank/scrub": "2026-12-01T03:00:00Z errors=2", "pool/tank/capacity": "critical",
		"pool/apps/status": "ONLINE", "pool/apps/capacity": "high",
		"pool/cold/status": "ONLINE", "pool/cold/capacity": "normal",
		"snapshot_task/tank/data#3/state": "error", "snapshot_task/tank/x#4/state": "ok",
		"system/truenas/update": "26.04.1", "system/truenas/reboot": "required",
		"certificate/a/expiry": "expiring", "certificate/b/expiry": "ok", "certificate/c/expiry": "expired",
		"certificate/d/expiry": "unknown", "certificate/e/expiry": "expired",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	if len(in.FactSources) != 5 {
		t.Fatalf("sources %v", in.FactSources)
	}
	// TrueNAS could not check for updates: unknown, not "none".
	h.Update.Code = "ERROR"
	for _, f := range BuildInput(now, false, nil, st, nil, false, h).Facts {
		if f.Fact == "update" && f.Value != "unknown" {
			t.Fatalf("update with ERROR = %q", f.Value)
		}
	}
	// Failed sources are not named; nil health names only app.
	in = BuildInput(now, false, nil, st, nil, false, &HealthReads{PoolsOK: true})
	if !reflect.DeepEqual(in.FactSources, []string{"pool"}) {
		t.Fatalf("sources %v", in.FactSources)
	}
	in = BuildInput(now, false, nil, st, []truenas.App{{Name: "n", State: "S"}}, true, nil)
	if !reflect.DeepEqual(in.FactSources, []string{"app"}) {
		t.Fatalf("sources %v", in.FactSources)
	}
}

func TestCapacitySamples(t *testing.T) {
	s := openAt(t, filepath.Join(t.TempDir(), "c.db"))
	defer s.Close()
	d0 := time.Date(2025, 1, 1, 23, 0, 0, 0, time.UTC)
	rec := func(at time.Time, alloc int64) {
		if err := s.RecordCapacity(at, []CapacitySample{{Pool: "tank", Allocated: alloc, Size: 100}}); err != nil {
			t.Fatal(err)
		}
	}
	rec(d0, 10)
	rec(d0.Add(time.Hour*-20), 20) // same UTC day: kept first
	rec(d0.Add(2*time.Hour), 30)   // next day
	if cs, _ := s.CapacitySamples(); len(cs) != 2 || cs[0].Allocated != 10 || cs[0].Date != "2025-01-01" || cs[1].Date != "2025-01-02" {
		t.Fatalf("%+v", cs)
	}
	rec(d0.Add(CapacityRetention+48*time.Hour), 40) // prunes the two old days
	if cs, _ := s.CapacitySamples(); len(cs) != 1 || cs[0].Allocated != 40 {
		t.Fatalf("%+v", cs)
	}
}
