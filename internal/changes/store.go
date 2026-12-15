package changes

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Retention is how long journal entries are kept (design §6).
const Retention = 30 * 24 * time.Hour

var (
	bMeta    = []byte("meta")
	bJournal = []byte("journal")
	bCap     = []byte("capacity") // daily pool capacity samples (D31); additive, format stays 1
	kState   = []byte("state")
	kEpoch   = []byte("epoch")
	kFloor   = []byte("floor")
	kHWM     = []byte("hwm")
)

// Options tunes a Store. The zero value is production behaviour.
type Options struct {
	NoSync    bool          // tests only: skip fsync
	Retention time.Duration // default Retention
}

// Store is the bbolt-backed tracker state and journal. Safe for concurrent
// use (bbolt serialises writers).
type Store struct {
	db  *bolt.DB
	key []byte
	ret time.Duration

	crash func() error // tests: called inside Apply's transaction before commit
}

// maxClockJump bounds how far one Apply may advance recorded time past the
// persisted high-water mark; a forward clock jump cannot wipe the journal.
const maxClockJump = 24 * 60 * 60

// Open opens (creating if needed) the store at path. key signs cursors and
// must be at least 16 bytes. A new file gets a random epoch, so cursors from
// a wiped store are recognised as foreign.
func Open(path string, key []byte, opt Options) (*Store, error) {
	if len(key) < 16 {
		return nil, errors.New("changes: cursor key must be at least 16 bytes")
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 5 * time.Second, NoSync: opt.NoSync})
	if err != nil {
		return nil, err
	}
	s := &Store{db: db, key: slices.Clone(key), ret: opt.Retention}
	if s.ret <= 0 {
		s.ret = Retention
	}
	err = db.Update(func(tx *bolt.Tx) error {
		m, err := tx.CreateBucketIfNotExists(bMeta)
		if err != nil {
			return err
		}
		if _, err := tx.CreateBucketIfNotExists(bJournal); err != nil {
			return err
		}
		if _, err := tx.CreateBucketIfNotExists(bCap); err != nil {
			return err
		}
		if m.Get(kEpoch) == nil {
			var b [8]byte
			if _, err := rand.Read(b[:]); err != nil {
				return err
			}
			return m.Put(kEpoch, b[:])
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func u64(b []byte) uint64 {
	if len(b) != 8 {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}

func putU64(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return b[:]
}

func loadState(tx *bolt.Tx) (State, error) {
	var st State
	if v := tx.Bucket(bMeta).Get(kState); v != nil {
		if err := json.Unmarshal(v, &st); err != nil {
			return State{}, fmt.Errorf("changes: corrupt state: %w", err)
		}
	}
	return st, nil
}

// Apply runs Step on the stored state and commits the new state, the new
// journal entries and retention pruning in one transaction. It returns the
// entries produced. A crash leaves either all of it or none.
func (s *Store) Apply(in Input) ([]Entry, error) {
	var out []Entry
	err := s.db.Update(func(tx *bolt.Tx) error {
		st, err := loadState(tx)
		if err != nil {
			return err
		}
		m, j := tx.Bucket(bMeta), tx.Bucket(bJournal)
		// Recorded time is monotonic: never before the high-water mark, at
		// most 24 h past it. Entries carry this clamped time.
		if hwm := int64(u64(m.Get(kHWM))); hwm > 0 {
			in.At = min(max(in.At, hwm), hwm+maxClockJump)
		}
		if err := m.Put(kHWM, putU64(uint64(in.At))); err != nil {
			return err
		}
		next, entries := Step(st, in)
		out = entries
		for _, e := range entries {
			b, err := json.Marshal(e)
			if err != nil {
				return err
			}
			if err := j.Put(putU64(e.Seq), b); err != nil {
				return err
			}
		}
		// Retention: drop entries older than the window; floor is the
		// highest sequence dropped.
		cutoff := in.At - int64(s.ret/time.Second)
		floor := u64(m.Get(kFloor))
		c := j.Cursor()
		for k, v := c.First(); k != nil; k, v = c.First() { // First after Delete: Next would skip one
			var e Entry
			if json.Unmarshal(v, &e) != nil || e.At >= cutoff {
				break
			}
			floor = u64(k)
			if err := c.Delete(); err != nil {
				return err
			}
		}
		if floor != u64(m.Get(kFloor)) {
			if err := m.Put(kFloor, putU64(floor)); err != nil {
				return err
			}
		}
		if len(entries) > 0 || !next.Equal(st) || m.Get(kState) == nil {
			b, err := json.Marshal(next)
			if err != nil {
				return err
			}
			if err := m.Put(kState, b); err != nil {
				return err
			}
		}
		if s.crash != nil {
			return s.crash()
		}
		return nil
	})
	return out, err
}

// Baseline is the current state, for a caller with no usable cursor.
type Baseline struct {
	Reachable bool     `json:"reachable"`
	Seq       uint64   `json:"seq"`
	Alerts    []Alert  `json:"alerts"`  // sorted by id; Level only
	Updates   []Update `json:"updates"` // sorted by key
	Health    []Fact   `json:"health"`  // sorted by key (D31)
}

// Result answers Changes.
type Result struct {
	// Reset: the cursor was too old (or from another store); Baseline
	// replaces whatever the caller held.
	Reset    bool      `json:"reset,omitempty"`
	Baseline *Baseline `json:"baseline,omitempty"`
	Entries  []Entry   `json:"entries"`
	Cursor   string    `json:"cursor"`
	// HasMore: ChangesPage stopped at its limit; Cursor sits at the last
	// entry returned.
	HasMore bool `json:"has_more,omitempty"`
}

func baselineOf(st State) *Baseline {
	b := &Baseline{Reachable: !st.Unreachable, Seq: st.Seq, Alerts: []Alert{}, Updates: []Update{}, Health: []Fact{}}
	for _, id := range sortedUnion(st.Alerts, map[string]struct{}{}) {
		b.Alerts = append(b.Alerts, Alert{ID: id, Level: st.Alerts[id]})
	}
	keys := sortedUnion(st.Updates, map[string]struct{}{})
	for _, k := range keys {
		b.Updates = append(b.Updates, st.Updates[k])
	}
	for _, k := range sortedUnion(st.Facts, map[string]struct{}{}) {
		b.Health = append(b.Health, st.Facts[k])
	}
	return b
}

// Changes returns what happened after cursor. An empty cursor yields the
// baseline and a cursor at the current head. A cursor that verifies but is
// out of range (older than retention, newer than the head, or from another
// epoch) yields the baseline with Reset. A cursor that fails verification is
// ErrBadCursor.
func (s *Store) Changes(cursor string) (Result, error) { return s.ChangesPage(cursor, 0) }

// ChangesPage is Changes capped at limit entries (0 = no cap). When more are
// waiting, HasMore is set and Cursor is minted, in the same transaction, at
// the last entry returned, so epoch and sequence always belong together.
func (s *Store) ChangesPage(cursor string, limit int) (Result, error) {
	var res Result
	err := s.db.View(func(tx *bolt.Tx) error {
		m, j := tx.Bucket(bMeta), tx.Bucket(bJournal)
		st, err := loadState(tx)
		if err != nil {
			return err
		}
		epoch, floor, head := u64(m.Get(kEpoch)), u64(m.Get(kFloor)), st.Seq
		res.Cursor = encodeCursor(s.key, epoch, head)
		res.Entries = []Entry{}
		if cursor == "" {
			res.Baseline = baselineOf(st)
			return nil
		}
		ce, cs, err := decodeCursor(s.key, cursor)
		if err != nil {
			return err
		}
		if ce != epoch || cs < floor || cs > head {
			res.Reset, res.Baseline = true, baselineOf(st)
			return nil
		}
		c := j.Cursor()
		for k, v := c.Seek(putU64(cs + 1)); k != nil; k, v = c.Next() {
			if limit > 0 && len(res.Entries) == limit {
				res.HasMore = true
				res.Cursor = encodeCursor(s.key, epoch, res.Entries[len(res.Entries)-1].Seq)
				break
			}
			var e Entry
			if err := json.Unmarshal(v, &e); err != nil {
				return fmt.Errorf("changes: corrupt journal entry: %w", err)
			}
			res.Entries = append(res.Entries, e)
		}
		return nil
	})
	return res, err
}

// Reconstruct applies entries to a baseline, as a client would. It is the
// definition of "baseline + journal" in the §6 invariants.
func Reconstruct(b Baseline, entries []Entry) Baseline {
	alerts := map[string]string{}
	for _, a := range b.Alerts {
		alerts[a.ID] = a.Level
	}
	ups := map[string]Update{}
	for _, u := range b.Updates {
		ups[u.Key()] = u
	}
	facts := map[string]Fact{}
	for _, f := range b.Health {
		facts[f.Key()] = f
	}
	reach := b.Reachable
	for _, e := range entries {
		switch e.Kind {
		case AlertNew, AlertLevelChanged:
			alerts[e.ID] = e.Level
		case AlertCleared:
			delete(alerts, e.ID)
		case UpdateNew:
			u := Update{Name: e.Name, Kind: e.UpdateKind, Version: e.Version}
			ups[u.Key()] = u
		case UpdateResolved:
			delete(ups, Update{Name: e.Name, Kind: e.UpdateKind, Version: e.Version}.Key())
		case HealthChanged:
			f := Fact{Type: e.FactType, Subject: e.Subject, Fact: e.Fact, Value: e.Value}
			if e.Value == "" {
				delete(facts, f.Key())
			} else {
				facts[f.Key()] = f
			}
		case NASUnreachable:
			reach = false
		case NASReachable:
			reach = true
		}
	}
	return *baselineOf(State{Unreachable: !reach, Alerts: alerts, Updates: ups, Facts: facts})
}

// cursorAt mints a cursor at seq for this store.
func (s *Store) cursorAt(seq uint64) string {
	var e uint64
	s.db.View(func(tx *bolt.Tx) error { e = u64(tx.Bucket(bMeta).Get(kEpoch)); return nil })
	return encodeCursor(s.key, e, seq)
}

// CapacityRetention is how long daily capacity samples are kept (design §6).
const CapacityRetention = 400 * 24 * time.Hour

// CapacitySample is one pool's allocated and size on one UTC day.
type CapacitySample struct {
	Date      string `json:"date"` // YYYY-MM-DD, UTC
	Pool      string `json:"pool"`
	Allocated int64  `json:"allocated"`
	Size      int64  `json:"size"`
}

// RecordCapacity stores one sample per pool for the UTC day of at, unless
// that day already has one, and drops samples older than CapacityRetention.
func (s *Store) RecordCapacity(at time.Time, samples []CapacitySample) error {
	day := at.UTC().Format("2006-01-02")
	oldest := at.UTC().Add(-CapacityRetention).Format("2006-01-02")
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bCap)
		for _, c := range samples {
			c.Date = day
			k := []byte(day + "\x1f" + c.Pool)
			if b.Get(k) != nil {
				continue
			}
			v, err := json.Marshal(c)
			if err != nil {
				return err
			}
			if err := b.Put(k, v); err != nil {
				return err
			}
		}
		cur := b.Cursor()
		for k, _ := cur.First(); k != nil && string(k) < oldest; k, _ = cur.First() {
			if err := cur.Delete(); err != nil {
				return err
			}
		}
		return nil
	})
}

// CapacitySamples returns every stored sample, oldest first.
func (s *Store) CapacitySamples() ([]CapacitySample, error) {
	var out []CapacitySample
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bCap).ForEach(func(_, v []byte) error {
			var c CapacitySample
			if err := json.Unmarshal(v, &c); err != nil {
				return err
			}
			out = append(out, c)
			return nil
		})
	})
	return out, err
}

// PoolCapacity returns pool's samples dated on or after since (UTC day),
// oldest first.
func (s *Store) PoolCapacity(pool string, since time.Time) ([]CapacitySample, error) {
	all, err := s.CapacitySamples()
	if err != nil {
		return nil, err
	}
	from := since.UTC().Format("2006-01-02")
	var out []CapacitySample
	for _, c := range all {
		if c.Pool == pool && c.Date >= from {
			out = append(out, c)
		}
	}
	return out, nil
}

// Recent reports how many journal entries are at or after since, and the
// newest n of them, newest first (get_overview, D35).
func (s *Store) Recent(since time.Time, n int) (int, []Entry, error) {
	count := 0
	latest := []Entry{}
	err := s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bJournal).Cursor()
		for k, v := c.Last(); k != nil; k, v = c.Prev() {
			var e Entry
			if err := json.Unmarshal(v, &e); err != nil {
				return fmt.Errorf("changes: corrupt journal entry: %w", err)
			}
			if e.At < since.Unix() {
				break
			}
			count++
			if len(latest) < n {
				latest = append(latest, e)
			}
		}
		return nil
	})
	return count, latest, err
}
