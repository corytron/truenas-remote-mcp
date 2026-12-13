package datafmt

// The upgrade simulation (design §7.1, §8): seeded random scenarios of
// opens with builds that know different formats (upgrades, no-ops, refused
// downgrades, skipped versions), writes through the real stores, and crashes
// inside the migration transaction, against a test-only chain of fake formats
// 1..4. Each scenario is a JSON trace of events with their expected outcomes,
// computed by a reference model, so traces generated elsewhere (the GPU
// upgradesim to follow) can be replayed here with -upgradesim.trace.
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
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/corytron/truenas-remote-mcp/internal/changes"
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

const maxFmt = 4 // the fake chain: formats 1..4

// Event is one step of a trace. Expect is "ok", "refused" or "crash".
type Event struct {
	Op     string `json:"op"`              // "open" or "write"
	Build  int    `json:"build,omitempty"` // open: the newest format the build knows
	Crash  int    `json:"crash,omitempty"` // open: fail the migration to this format (0 none)
	Panic  bool   `json:"panic,omitempty"` // open: the crash aborts the transaction by panic
	N      int    `json:"n,omitempty"`     // write: how many records of each kind
	Expect string `json:"expect,omitempty"`
}

// Trace is one scenario.
type Trace struct {
	Seed   uint64  `json:"seed"`
	Legacy bool    `json:"legacy"` // start from an unversioned (format 1) file
	Events []Event `json:"events"`
}

// generate builds a random trace and its expected outcomes.
func generate(seed uint64) Trace {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	tr := Trace{Seed: seed, Legacy: r.IntN(2) == 0}
	stamp := 0 // 0 = no file yet
	if tr.Legacy {
		stamp = 1
	}
	open := false
	for i, n := 0, 6+r.IntN(10); i < n; i++ {
		if open && r.IntN(3) == 0 {
			tr.Events = append(tr.Events, Event{Op: "write", N: 1 + r.IntN(3), Expect: "ok"})
			continue
		}
		e := Event{Op: "open", Build: 1 + r.IntN(maxFmt)}
		switch {
		case stamp > e.Build:
			e.Expect, open = "refused", false
		case stamp > 0 && stamp < e.Build && r.IntN(4) == 0:
			e.Crash = stamp + 1 + r.IntN(e.Build-stamp)
			e.Panic = r.IntN(2) == 0
			e.Expect, open = "crash", false
		default:
			e.Expect, open, stamp = "ok", true, e.Build
		}
		tr.Events = append(tr.Events, e)
	}
	return tr
}

// model is the reference state.
type model struct {
	stamp    int
	applied  [maxFmt + 1]int // applied[f]: times the migration to f ran
	sentinel string          // fake-format record, "" if never written
	refresh  []string        // refresh hashes stored through oauth.BoltStore
	creds    map[string]string
	cursor   string // first change cursor
	since    int    // journal entries after cursor
	at       int64
}

// chain returns the fake migrations to format build. Each counts itself in
// bucket fx_applied and transforms the sentinel: 2 renames the key, 3
// re-encodes the value as hex, 4 moves it to a new bucket. crash makes the
// migration to that format fail after its work.
func chain(build, crash int, panics bool) []Migration {
	var migs []Migration
	for to := 2; to <= build; to++ {
		to := to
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
			if fx := tx.Bucket([]byte("fx")); fx != nil {
				switch to {
				case 2:
					if v := fx.Get([]byte("name")); v != nil {
						fx.Put([]byte("label"), append([]byte(nil), v...))
						fx.Delete([]byte("name"))
					}
				case 3:
					if v := fx.Get([]byte("label")); v != nil {
						fx.Put([]byte("label"), []byte(hex.EncodeToString(v)))
					}
				case 4:
					if v := fx.Get([]byte("label")); v != nil {
						b, err := tx.CreateBucket([]byte("fx4"))
						if err != nil {
							return err
						}
						b.Put([]byte("label"), append([]byte(nil), v...))
					}
					if err := tx.DeleteBucket([]byte("fx")); err != nil {
						return err
					}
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

func putSentinel(tx *bolt.Tx, f int, s string) error {
	name, key, val := "fx", "label", []byte(s)
	switch f {
	case 1:
		key = "name"
	case 3:
		val = []byte(hex.EncodeToString(val))
	case 4:
		name, val = "fx4", []byte(hex.EncodeToString(val))
	}
	b, err := tx.CreateBucketIfNotExists([]byte(name))
	if err != nil {
		return err
	}
	return b.Put([]byte(key), val)
}

func getSentinel(tx *bolt.Tx, f int) (string, error) {
	name, key := "fx", "label"
	if f == 1 {
		key = "name"
	}
	if f == 4 {
		name = "fx4"
	}
	b := tx.Bucket([]byte(name))
	if b == nil || b.Get([]byte(key)) == nil {
		return "", nil
	}
	v := b.Get([]byte(key))
	if f >= 3 {
		d, err := hex.DecodeString(string(v))
		return string(d), err
	}
	return string(v), nil
}

type sim struct {
	t    testing.TB
	dir  string
	m    model
	open int // build of the last successful open, 0 if none
	n    int // record counter for unique ids
}

func (s *sim) paths() []string {
	return []string{filepath.Join(s.dir, "oauth.db"), filepath.Join(s.dir, "changes.db")}
}

var cursorKey = []byte("0123456789abcdef0123456789abcdef")

// prepare runs Prepare on both files as PrepareDir does, recovering a panic.
func (s *sim) prepare(e Event) (err error) {
	for _, p := range s.paths() {
		func() {
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("panic: %v", r)
				}
			}()
			_, err = Prepare(p, s.dir, "sim", e.Build, chain(e.Build, e.Crash, e.Panic))
		}()
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *sim) step(e Event) error {
	switch e.Op {
	case "write":
		return s.write(e.N)
	case "open":
	default:
		return fmt.Errorf("unknown op %q", e.Op)
	}
	var before [][32]byte
	for _, p := range s.paths() {
		if _, err := os.Stat(p); err == nil {
			before = append(before, fileHash(s.t, p))
		}
	}
	err := s.prepare(e)
	var tn *TooNewError
	got := "ok"
	switch {
	case errors.As(err, &tn):
		got = "refused"
		if tn.Found.Format != s.m.stamp || tn.Reader != e.Build {
			return fmt.Errorf("refusal names format %d reader %d, model %d build %d", tn.Found.Format, tn.Reader, s.m.stamp, e.Build)
		}
		for i, p := range s.paths()[:len(before)] {
			if fileHash(s.t, p) != before[i] {
				return fmt.Errorf("refused open modified %s", filepath.Base(p))
			}
		}
	case err != nil && e.Crash > 0:
		got = "crash"
	case err != nil:
		return err
	}
	if got != e.Expect {
		return fmt.Errorf("open build %d: got %s, expected %s (err %v)", e.Build, got, e.Expect, err)
	}
	s.open = 0
	if got == "ok" {
		if s.m.stamp == 0 { // a new file is stamped without migrating
			s.m.stamp = e.Build
		}
		for f := s.m.stamp + 1; f <= e.Build; f++ {
			s.m.applied[f]++
		}
		s.m.stamp = e.Build
		s.open = e.Build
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
	if s.m.stamp == 0 {
		return nil
	}
	for _, p := range paths {
		m, ok, err := Read(p)
		if err == nil && !ok && s.m.stamp == 1 {
			continue // unversioned reads as format 1 (a crash before the first stamp)
		}
		if err != nil || !ok || m.Format != s.m.stamp {
			return fmt.Errorf("%s stamp %+v %v %v, model %d", filepath.Base(p), m, ok, err, s.m.stamp)
		}
	}
	db, err := bolt.Open(paths[0], 0o600, &bolt.Options{ReadOnly: true})
	if err != nil {
		return err
	}
	defer db.Close()
	err = db.View(func(tx *bolt.Tx) error {
		for f := 2; f <= maxFmt; f++ {
			n := 0
			if a := tx.Bucket([]byte("fx_applied")); a != nil {
				n, _ = strconv.Atoi(string(a.Get([]byte("m" + strconv.Itoa(f)))))
			}
			if n != s.m.applied[f] {
				return fmt.Errorf("migration to %d applied %d times, model %d", f, n, s.m.applied[f])
			}
		}
		if got, err := getSentinel(tx, s.m.stamp); err != nil || got != s.m.sentinel {
			return fmt.Errorf("sentinel %q (%v) at format %d, model %q", got, err, s.m.stamp, s.m.sentinel)
		}
		b := tx.Bucket([]byte("passkeys"))
		for id, c := range s.m.creds {
			if b == nil || string(b.Get([]byte(id))) != c {
				return fmt.Errorf("passkey %s lost", id)
			}
		}
		return nil
	})
	db.Close()
	if err != nil {
		return err
	}
	if len(s.m.refresh) > 0 {
		ost, err := oauth.OpenBoltStore(paths[0])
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
	}
	if s.m.cursor != "" {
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

func run(t testing.TB, tr Trace) error {
	s := &sim{t: t, dir: t.TempDir(), m: model{creds: map[string]string{}}}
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
		s.m.stamp = 1
	}
	for i, e := range tr.Events {
		if err := s.step(e); err != nil {
			return fmt.Errorf("event %d %+v: %w", i, e, err)
		}
	}
	return nil
}

func TestUpgradeSim(t *testing.T) {
	saved := openOptions
	openOptions.NoSync = true
	t.Cleanup(func() { openOptions = saved })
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
	workers := runtime.GOMAXPROCS(0)
	t.Run("workers", func(t *testing.T) {
		for w := 0; w < workers; w++ {
			w := w
			t.Run(strconv.Itoa(w), func(t *testing.T) {
				t.Parallel()
				for i := w; i < len(traces); i += workers {
					if err := run(t, traces[i]); err != nil {
						j, _ := json.Marshal(traces[i])
						t.Fatalf("seed %d: %v\ntrace: %s", traces[i].Seed, err, j)
					}
				}
			})
		}
	})
}

// TestUpgradeSimCoverage: the generator reaches every kind of event.
func TestUpgradeSimCoverage(t *testing.T) {
	seen := map[string]bool{}
	for i := uint64(1); i <= 500; i++ {
		tr := generate(i)
		stamp := 0
		if tr.Legacy {
			stamp = 1
		}
		for _, e := range tr.Events {
			k := e.Op + ":" + e.Expect
			if e.Op == "open" && e.Expect == "ok" && stamp > 0 {
				switch {
				case e.Build == stamp:
					k = "noop"
				case e.Build > stamp+1:
					k = "skip"
				}
			}
			if e.Panic {
				k += ":panic"
			}
			seen[k] = true
			if e.Expect == "ok" && e.Op == "open" {
				stamp = e.Build
			}
		}
	}
	for _, k := range []string{"write:ok", "open:ok", "noop", "skip", "open:refused", "open:crash", "open:crash:panic"} {
		if !seen[k] {
			t.Errorf("generator never produced %s", k)
		}
	}
}
