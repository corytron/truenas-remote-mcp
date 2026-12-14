package datafmt

// The upgrade simulation (design §7.1, §8): seeded random scenarios of
// opens with builds that know different formats (upgrades, no-ops, refused
// downgrades, skipped versions), writes through the real stores, and crashes
// inside the migration transaction, against a test-only chain of fake formats
// 1..4. Each scenario is a JSON trace of events with their expected outcomes,
// computed by a reference model, so traces generated elsewhere (the GPU
// upgradesim in gpu-toolkit) can be replayed here: -upgradesim.trace=FILE
// (one JSON array) or UPGRADESIM_TRACES=DIR (one trace per *.json file; the
// default is testdata/upgradesim). Besides opens and writes a trace may
// crash in either file (between the two files of a multi-file open), damage
// a file (0 bytes or removed) and run the offline admin commands.
//
//	go test ./internal/datafmt -run UpgradeSim -upgradesim.scenarios=100000
//	go test ./internal/datafmt -run UpgradeSim -upgradesim.seed=42
//	go test ./internal/datafmt -run UpgradeSim -upgradesim.trace=traces.json

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/corytron/truenas-remote-mcp/internal/changes"
	"github.com/corytron/truenas-remote-mcp/internal/cli"
	"github.com/corytron/truenas-remote-mcp/internal/oauth"
)

var (
	simScenarios = flag.Int("upgradesim.scenarios", envInt("UPGRADESIM_SCENARIOS", 2000), "number of random scenarios")
	simSeed      = flag.Uint64("upgradesim.seed", 0, "base seed (0 = time-based, printed)")
	simTrace     = flag.String("upgradesim.trace", "", "replay a JSON array of traces instead of generating")
)

func envInt(k string, d int) int {
	if n, err := strconv.Atoi(os.Getenv(k)); err == nil && n > 0 {
		return n
	}
	return d
}

const maxFmt = 6 // the fake chain: formats 1..6

// Event is one step of a trace. Expect is "ok", "refused" or "crash" for an
// open and "ok", "refused" or "nodata" for an admin command.
type Event struct {
	Op     string `json:"op"`              // "open", "write", "damage" or "admin"
	Build  int    `json:"build,omitempty"` // open, admin: the newest format the build knows
	Crash  int    `json:"crash,omitempty"` // open: fail the migration to this format (0 none)
	Panic  bool   `json:"panic,omitempty"` // open: the crash aborts the transaction by panic
	File   int    `json:"file,omitempty"`  // open: file the crash is in (1 oauth.db, the default; 2 changes.db); damage: file hit
	Kind   string `json:"kind,omitempty"`  // damage: "zero" or "remove"; admin: "revoke" or "reset"
	N      int    `json:"n,omitempty"`     // write: how many records of each kind
	Expect string `json:"expect,omitempty"`
}

// Trace is one scenario.
type Trace struct {
	Name   string  `json:"name,omitempty"`
	Seed   uint64  `json:"seed"`
	Legacy bool    `json:"legacy"` // start from an unversioned (format 1) file
	Events []Event `json:"events"`
}

// generate builds a random trace and its expected outcomes.
func generate(seed uint64) Trace {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	tr := Trace{Seed: seed, Legacy: r.IntN(2) == 0}
	m := newModel(tr.Legacy)
	open := false
	for i, n := 0, 6+r.IntN(10); i < n; i++ {
		switch x := r.IntN(20); {
		case open && x < 6:
			tr.Events = append(tr.Events, Event{Op: "write", N: 1 + r.IntN(3), Expect: "ok"})
		case x < 8 && i > 0:
			e := Event{Op: "admin", Build: 1 + r.IntN(maxFmt), Kind: []string{"revoke", "reset"}[r.IntN(2)]}
			e.Expect = m.admin(e)
			tr.Events = append(tr.Events, e)
		case x < 10 && i > 0:
			e := Event{Op: "damage", File: 1 + r.IntN(2), Kind: []string{"zero", "remove"}[r.IntN(2)]}
			m.damage(e.File)
			open = false
			tr.Events = append(tr.Events, e)
		default:
			e := Event{Op: "open", Build: 1 + r.IntN(maxFmt)}
			if e.Build > 1 && r.IntN(4) == 0 {
				e.Crash = 2 + r.IntN(e.Build-1)
				e.Panic = r.IntN(2) == 0
				e.File = 1 + r.IntN(2)
			}
			e.Expect = m.open(e)
			open = e.Expect == "ok"
			tr.Events = append(tr.Events, e)
		}
	}
	return tr
}

// model is the reference state. stamp[0] is oauth.db and stamp[1] is
// changes.db; 0 means the file is missing or empty (new).
type model struct {
	stamp    [2]int
	applied  [2][maxFmt + 1]int // applied[i][f]: times the migration to f ran in file i
	sentinel string             // fake-format record, "" if never written
	refresh  []string           // refresh hashes stored through oauth.BoltStore
	creds    map[string]string
	cursor   string // first change cursor
	since    int    // journal entries after cursor
	at       int64
}

func newModel(legacy bool) *model {
	m := &model{creds: map[string]string{}}
	if legacy {
		m.stamp = [2]int{1, 1}
	}
	return m
}

// open is the contract of PrepareDir (design §7.1): refuse before any write
// if a file is newer than the build; else new files are stamped without
// migrating, old ones migrate in one transaction each, oauth.db first; a
// crash in a file leaves it as it was and the files before it migrated.
func (m *model) open(e Event) string {
	for _, s := range m.stamp {
		if s > e.Build {
			return "refused"
		}
	}
	cf := max(e.File, 1) - 1
	for i, s := range m.stamp {
		switch {
		case s == 0:
			m.stamp[i] = e.Build
		case s < e.Build:
			if i == cf && e.Crash > s && e.Crash <= e.Build {
				return "crash"
			}
			for f := s + 1; f <= e.Build; f++ {
				m.applied[i][f]++
			}
			m.stamp[i] = e.Build
		}
	}
	return "ok"
}

// admin is the check of the offline commands (cmd main.go): oauth.db only,
// refuse if newer, refuse (without creating it) if new.
func (m *model) admin(e Event) string {
	switch {
	case m.stamp[0] > e.Build:
		return "refused"
	case m.stamp[0] == 0:
		return "nodata"
	}
	if e.Kind == "revoke" {
		m.refresh = nil
	} else {
		m.creds = map[string]string{}
	}
	return "ok"
}

// damage turns file (1 or 2) into a new one: its data is gone.
func (m *model) damage(file int) {
	m.stamp[file-1] = 0
	m.applied[file-1] = [maxFmt + 1]int{}
	if file == 1 {
		m.sentinel, m.refresh, m.creds = "", nil, map[string]string{}
	} else {
		m.cursor, m.since = "", 0
	}
}

// layout is where format f keeps the sentinel and how it encodes the value:
// 1 key "name", 2 key "label", 3 hex, 4 bucket fx4, 5 "v5:" prefix, 6 bucket fx6.
func layout(f int) (bucket, key string) {
	switch {
	case f == 1:
		return "fx", "name"
	case f <= 3:
		return "fx", "label"
	case f <= 5:
		return "fx4", "label"
	}
	return "fx6", "label"
}

func encode(f int, s string) []byte {
	v := []byte(s)
	if f >= 3 {
		v = []byte(hex.EncodeToString(v))
	}
	if f >= 5 {
		v = append([]byte("v5:"), v...)
	}
	return v
}

func decode(f int, v []byte) (string, error) {
	if f >= 5 {
		v = []byte(strings.TrimPrefix(string(v), "v5:"))
	}
	if f >= 3 {
		d, err := hex.DecodeString(string(v))
		return string(d), err
	}
	return string(v), nil
}

func putSentinel(tx *bolt.Tx, f int, s string) error {
	name, key := layout(f)
	b, err := tx.CreateBucketIfNotExists([]byte(name))
	if err != nil {
		return err
	}
	return b.Put([]byte(key), encode(f, s))
}

// getSentinel returns "" if none is stored.
func getSentinel(tx *bolt.Tx, f int) (string, error) {
	name, key := layout(f)
	b := tx.Bucket([]byte(name))
	if b == nil || b.Get([]byte(key)) == nil {
		return "", nil
	}
	return decode(f, b.Get([]byte(key)))
}

// chain returns the fake migrations to format build. Each counts itself in
// bucket fx_applied and moves the sentinel from the layout of the format
// before to that of the format it migrates to. crash makes the migration to
// that format fail after its work, by error or by panic.
func chain(build, crash int, panics bool) []Migration {
	var migs []Migration
	for to := 2; to <= build; to++ {
		migs = append(migs, func(tx *bolt.Tx) error {
			a, err := tx.CreateBucketIfNotExists([]byte("fx_applied"))
			if err != nil {
				return err
			}
			k := []byte("m" + strconv.Itoa(to))
			n, _ := strconv.Atoi(string(a.Get(k)))
			if err := a.Put(k, []byte(strconv.Itoa(n+1))); err != nil {
				return err
			}
			if v, err := getSentinel(tx, to-1); err != nil {
				return err
			} else if v != "" {
				ob, ok := layout(to - 1)
				if err := tx.Bucket([]byte(ob)).Delete([]byte(ok)); err != nil {
					return err
				}
				if nb, _ := layout(to); nb != ob {
					if err := tx.DeleteBucket([]byte(ob)); err != nil {
						return err
					}
				}
				if err := putSentinel(tx, to, v); err != nil {
					return err
				}
			}
			if to == crash {
				if panics {
					panic("simulated crash")
				}
				return errors.New("simulated crash")
			}
			return nil
		})
	}
	return migs
}

type sim struct {
	t    testing.TB
	dir  string
	m    *model
	open int // build of the last successful open, 0 if none
	n    int // record counter for unique ids
}

func (s *sim) paths() []string {
	return []string{filepath.Join(s.dir, "oauth.db"), filepath.Join(s.dir, "changes.db")}
}

var cursorKey = []byte("0123456789abcdef0123456789abcdef")

// fstate is a file as the disk has it.
type fstate struct {
	exists bool
	hash   [32]byte
}

func (s *sim) snapshot() []fstate {
	var out []fstate
	for _, p := range s.paths() {
		if _, err := os.Stat(p); err != nil {
			out = append(out, fstate{})
			continue
		}
		out = append(out, fstate{true, fileHash(s.t, p)})
	}
	return out
}

func (s *sim) unchanged(before []fstate) error {
	for i, f := range s.snapshot() {
		if f != before[i] {
			return fmt.Errorf("%s changed (existed %v, now %v)", filepath.Base(s.paths()[i]), before[i].exists, f.exists)
		}
	}
	return nil
}

// prepare is PrepareDir on the sim's files (the real one is fixed to
// datafmt.Current): every file checked before any is written, then each
// prepared in order. A panic is recovered as the crash it simulates.
func (s *sim) prepare(e Event) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	for _, p := range s.paths() {
		if _, err := Check(p, s.dir, e.Build); err != nil {
			return err
		}
	}
	for i, p := range s.paths() {
		crash := 0
		if i == max(e.File, 1)-1 {
			crash = e.Crash
		}
		if _, err := Prepare(p, s.dir, "sim", e.Build, chain(e.Build, crash, e.Panic)); err != nil {
			return err
		}
	}
	return nil
}

func (s *sim) step(e Event) error {
	switch e.Op {
	case "write":
		return s.write(e.N)
	case "damage":
		p := s.paths()[e.File-1]
		var err error
		if e.Kind == "zero" {
			err = os.WriteFile(p, nil, 0o600) // empty it, or create it empty
		} else if err = os.Remove(p); errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		if err != nil {
			return err
		}
		s.m.damage(e.File)
		s.open = 0
		return s.verify()
	case "admin":
		return s.admin(e)
	case "open":
	default:
		return fmt.Errorf("unknown op %q", e.Op)
	}
	before := s.snapshot()
	want := s.m.open(e)
	err := s.prepare(e)
	var tn *TooNewError
	got := "ok"
	switch {
	case errors.As(err, &tn):
		got = "refused"
		hi := 0 // the first file newer than the build is the one named
		for _, f := range s.m.stamp {
			if f > e.Build {
				hi = f
				break
			}
		}
		if tn.Reader != e.Build || tn.Found.Format != hi {
			return fmt.Errorf("refusal names format %d reader %d, model %d build %d", tn.Found.Format, tn.Reader, hi, e.Build)
		}
		if err := s.unchanged(before); err != nil {
			return fmt.Errorf("refused open modified: %w", err)
		}
	case err != nil && e.Crash > 0:
		got = "crash"
	case err != nil:
		return err
	}
	if got != e.Expect || got != want {
		return fmt.Errorf("open build %d: got %s, trace expected %s, model %s (err %v)", e.Build, got, e.Expect, want, err)
	}
	s.open = 0
	if got == "ok" {
		s.open = e.Build
	}
	return s.verify()
}

// admin runs revoke --all or passkey reset as cmd/truenas-remote-mcp does.
func (s *sim) admin(e Event) error {
	before := s.snapshot()
	want := s.m.admin(e)
	p := s.paths()[0]
	exists, err := Check(p, s.dir, e.Build)
	got := "ok"
	var tn *TooNewError
	switch {
	case errors.As(err, &tn):
		got = "refused"
	case err != nil:
		return err
	case !exists:
		got = "nodata"
	case e.Kind == "revoke":
		err = cli.RevokeAll(p, io.Discard)
	default:
		err = cli.ResetPasskeys(p, io.Discard)
	}
	if err != nil && got == "ok" {
		return err
	}
	if got != e.Expect || got != want {
		return fmt.Errorf("admin %s build %d: got %s, trace expected %s, model %s", e.Kind, e.Build, got, e.Expect, want)
	}
	if got != "ok" {
		if err := s.unchanged(before); err != nil {
			return fmt.Errorf("refused admin command modified: %w", err)
		}
	} else if after := s.snapshot(); after[1] != before[1] {
		return errors.New("admin command touched changes.db")
	}
	return s.verify()
}

// write stores records of each kind through the real stores and the
// sentinel in the current fake format.
func (s *sim) write(n int) error {
	if s.open == 0 {
		return errors.New("write without a successful open")
	}
	ost, err := oauth.OpenBoltStore(s.paths()[0])
	if err != nil {
		return err
	}
	defer ost.Close()
	for i := 0; i < n; i++ {
		s.n++
		id := "f" + strconv.Itoa(s.n)
		now := time.Unix(1_800_000_000, 0)
		err := ost.PutGrant("code"+id, oauth.Family{ID: id, ClientID: "https://client.example/c.json", Created: now},
			oauth.RefreshRecord{Hash: "r" + id, FamilyID: id}, oauth.AccessRecord{Hash: "a" + id, FamilyID: id, Expires: now.Add(time.Hour)})
		if err != nil {
			return err
		}
		s.m.refresh = append(s.m.refresh, "r"+id)
		cred := "cred-" + id
		err = ost.DB().Update(func(tx *bolt.Tx) error {
			b, err := tx.CreateBucketIfNotExists([]byte("passkeys"))
			if err != nil {
				return err
			}
			if err := b.Put([]byte(id), []byte(cred)); err != nil {
				return err
			}
			s.m.sentinel = "s" + id
			return putSentinel(tx, s.open, s.m.sentinel)
		})
		if err != nil {
			return err
		}
		s.m.creds[id] = cred
	}
	cs, err := changes.Open(s.paths()[1], cursorKey, changes.Options{NoSync: true})
	if err != nil {
		return err
	}
	defer cs.Close()
	if s.m.cursor == "" {
		s.m.at = 1_800_000_000
		if _, err := cs.Apply(changes.Input{At: s.m.at, Live: true}); err != nil {
			return err
		}
		res, err := cs.Changes("")
		if err != nil {
			return err
		}
		s.m.cursor = res.Cursor
	}
	for i := 0; i < n; i++ {
		s.m.at++
		s.n++
		got, err := cs.Apply(changes.Input{At: s.m.at, Live: true, Alerts: []changes.Alert{{ID: "a" + strconv.Itoa(s.n), Level: "WARNING", Klass: "K"}}})
		if err != nil {
			return err
		}
		s.m.since += len(got)
	}
	return nil
}

// verify reads everything back and compares with the model.
func (s *sim) verify() error {
	paths := s.paths()
	for i, p := range paths {
		st := s.m.stamp[i]
		if st == 0 {
			continue
		}
		m, ok, err := Read(p)
		if err == nil && !ok && st == 1 {
			continue // unversioned reads as format 1 (a crash before the first stamp)
		}
		if err != nil || !ok || m.Format != st {
			return fmt.Errorf("%s stamp %+v %v %v, model %d", filepath.Base(p), m, ok, err, st)
		}
		if err := s.checkApplied(i); err != nil {
			return err
		}
	}
	if s.m.stamp[0] > 0 {
		if err := s.verifyOAuth(); err != nil {
			return err
		}
	}
	if s.m.cursor != "" && s.m.stamp[1] > 0 {
		cs, err := changes.Open(paths[1], cursorKey, changes.Options{NoSync: true})
		if err != nil {
			return err
		}
		defer cs.Close()
		res, err := cs.ChangesPage(s.m.cursor, 1<<20)
		if err != nil || res.Reset || len(res.Entries) != s.m.since {
			return fmt.Errorf("changes from old cursor: reset %v, %d entries, model %d, err %v", res.Reset, len(res.Entries), s.m.since, err)
		}
	}
	return nil
}

// checkApplied compares each migration's run count in file i with the model.
func (s *sim) checkApplied(i int) error {
	db, err := bolt.Open(s.paths()[i], 0o600, &bolt.Options{ReadOnly: true})
	if err != nil {
		return err
	}
	defer db.Close()
	return db.View(func(tx *bolt.Tx) error {
		for f := 2; f <= maxFmt; f++ {
			n := 0
			if a := tx.Bucket([]byte("fx_applied")); a != nil {
				n, _ = strconv.Atoi(string(a.Get([]byte("m" + strconv.Itoa(f)))))
			}
			if n != s.m.applied[i][f] {
				return fmt.Errorf("%s: migration to %d applied %d times, model %d", filepath.Base(s.paths()[i]), f, n, s.m.applied[i][f])
			}
		}
		if i != 0 {
			return nil
		}
		if got, err := getSentinel(tx, s.m.stamp[0]); err != nil || got != s.m.sentinel {
			return fmt.Errorf("sentinel %q (%v) at format %d, model %q", got, err, s.m.stamp[0], s.m.sentinel)
		}
		b := tx.Bucket([]byte("passkeys"))
		for id, c := range s.m.creds {
			if b == nil || string(b.Get([]byte(id))) != c {
				return fmt.Errorf("passkey %s lost", id)
			}
		}
		if b != nil && b.Stats().KeyN != len(s.m.creds) {
			return fmt.Errorf("%d passkeys, model %d", b.Stats().KeyN, len(s.m.creds))
		}
		return nil
	})
}

func (s *sim) verifyOAuth() error {
	ost, err := oauth.OpenBoltStore(s.paths()[0])
	if err != nil {
		return err
	}
	defer ost.Close()
	for _, h := range s.m.refresh {
		if r, ok, err := ost.GetRefresh(h); err != nil || !ok || r.Used {
			return fmt.Errorf("refresh %s: %+v %v %v", h, r, ok, err)
		}
	}
	if f, _ := ost.ListFamilies(); len(f) != len(s.m.refresh) {
		return fmt.Errorf("%d families, model %d", len(f), len(s.m.refresh))
	}
	return nil
}

func run(t testing.TB, tr Trace) error {
	s := &sim{t: t, dir: t.TempDir(), m: newModel(tr.Legacy)}
	if tr.Legacy { // today's layout, written before stamps existed
		ost, err := oauth.OpenBoltStore(s.paths()[0])
		if err != nil {
			return err
		}
		ost.Close()
		cs, err := changes.Open(s.paths()[1], cursorKey, changes.Options{NoSync: true})
		if err != nil {
			return err
		}
		cs.Close()
	}
	for i, e := range tr.Events {
		if err := s.step(e); err != nil {
			return fmt.Errorf("event %d %+v: %w", i, e, err)
		}
	}
	return nil
}

func runAll(t *testing.T, traces []Trace) {
	saved := openOptions
	openOptions.NoSync = true
	t.Cleanup(func() { openOptions = saved })
	workers := runtime.GOMAXPROCS(0)
	t.Run("workers", func(t *testing.T) {
		for w := 0; w < workers; w++ {
			t.Run(strconv.Itoa(w), func(t *testing.T) {
				t.Parallel()
				for i := w; i < len(traces); i += workers {
					if err := run(t, traces[i]); err != nil {
						j, _ := json.Marshal(traces[i])
						t.Fatalf("trace %s seed %d: %v\ntrace: %s", traces[i].Name, traces[i].Seed, err, j)
					}
				}
			})
		}
	})
}

func TestUpgradeSim(t *testing.T) {
	var traces []Trace
	if *simTrace != "" {
		b, err := os.ReadFile(*simTrace)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &traces); err != nil {
			t.Fatal(err)
		}
	} else {
		base := *simSeed
		if base == 0 {
			base = uint64(time.Now().UnixNano())
		}
		t.Logf("base seed %d (-upgradesim.seed=%d to repeat), %d scenarios", base, base, *simScenarios)
		if testing.Short() && *simScenarios > 200 {
			*simScenarios = 200
		}
		for i := 0; i < *simScenarios; i++ {
			traces = append(traces, generate(base+uint64(i)))
		}
	}
	runAll(t, traces)
}

// TestUpgradeSimTraces replays the GPU upgradesim's traces (gpu-toolkit
// upgradesim --emit-traces): testdata/upgradesim keeps 50, and
// UPGRADESIM_TRACES=<dir> replays another directory.
func TestUpgradeSimTraces(t *testing.T) {
	dir := "testdata/upgradesim"
	if d := os.Getenv("UPGRADESIM_TRACES"); d != "" {
		dir = d
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if len(files) == 0 {
		t.Fatalf("no traces under %s", dir)
	}
	sort.Strings(files)
	var traces []Trace
	events := 0
	for _, fn := range files {
		b, err := os.ReadFile(fn)
		if err != nil {
			t.Fatal(err)
		}
		var tr Trace
		if err := json.Unmarshal(b, &tr); err != nil {
			t.Fatalf("%s: %v", fn, err)
		}
		events += len(tr.Events)
		traces = append(traces, tr)
	}
	t.Logf("%d traces (%d events) from %s", len(traces), events, dir)
	runAll(t, traces)
}

// TestUpgradeSimCoverage: the generator reaches every kind of event.
func TestUpgradeSimCoverage(t *testing.T) {
	seen := map[string]bool{}
	for i := uint64(1); i <= 500; i++ {
		tr := generate(i)
		m := newModel(tr.Legacy)
		for _, e := range tr.Events {
			k := e.Op + ":" + e.Expect
			switch e.Op {
			case "damage":
				k = "damage:" + e.Kind
			case "admin":
				k = "admin:" + e.Kind + ":" + e.Expect
			case "open":
				prev := m.stamp[0]
				if e.Expect == "ok" && prev > 0 {
					switch {
					case e.Build == prev:
						seen["noop"] = true
					case e.Build > prev+1:
						seen["skip"] = true
					}
				}
				if e.Expect == "crash" && e.File == 2 {
					seen["crash:file2"] = true
				}
				if e.Panic {
					k += ":panic"
				}
				m.open(e)
			}
			seen[k] = true
		}
	}
	for _, k := range []string{"write:ok", "open:ok", "noop", "skip", "open:refused", "open:crash", "open:crash:panic",
		"crash:file2", "damage:zero", "damage:remove", "admin:revoke:ok", "admin:reset:ok", "admin:revoke:refused", "admin:reset:nodata"} {
		if !seen[k] {
			t.Errorf("generator never produced %s", k)
		}
	}
}
