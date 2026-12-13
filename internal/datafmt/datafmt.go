// Package datafmt versions the stored data (design §7.1, D28). Every bbolt
// file in the data directory carries its own stamp, in bucket "format": the
// data-format number and the app version that last wrote it. The stamp lives
// in the file it describes so that a migration and its new stamp commit in
// one transaction; a separate stamp file could disagree with the data after a
// crash. The format number is one product-wide sequence shared by all files.
package datafmt

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Current is the data format this build writes and the newest it reads.
const Current = 1

// Migration moves a file from format i+1 to i+2 when it is the i-th entry
// (0-based) of a migration list. It runs inside the upgrade transaction.
type Migration func(tx *bolt.Tx) error

// Meta is the stamp.
type Meta struct {
	Format int    `json:"format"`
	App    string `json:"app"`
}

var (
	bFormat = []byte("format")
	kMeta   = []byte("meta")
)

// TooNewError is the refusal to read data from a newer build.
type TooNewError struct {
	Dir    string
	Found  Meta
	Reader int
}

func (e *TooNewError) Error() string {
	return fmt.Sprintf("data in %s was written by format %d (app %s); this build reads up to %d: use that version or newer",
		e.Dir, e.Found.Format, e.Found.App, e.Reader)
}

// Result reports what Prepare found and did.
type Result struct {
	From, To int  // format before and after; From is 0 for a new file
	Stamped  bool // the stamp was written (new, unversioned or migrated file)
}

// openOptions is the bbolt configuration; tests may set NoSync.
var openOptions = bolt.Options{Timeout: 5 * time.Second}

// Prepare brings the bbolt file at path to format current before the stores
// open it. dir names the data directory in the refusal. migs[i] migrates
// format i+1 to i+2 and len(migs) must be current-1. A new file is stamped
// current; an existing unversioned file is format 1. A file newer than
// current is refused with a *TooNewError and is not written to. All
// migrations and the new stamp commit in one transaction, so a failure leaves
// the file as it was.
func Prepare(path, dir, app string, current int, migs []Migration) (Result, error) {
	if len(migs) != current-1 {
		return Result{}, fmt.Errorf("datafmt: %d migrations for format %d", len(migs), current)
	}
	exists, m, ok, err := look(path)
	if err != nil {
		return Result{}, err
	}
	if ok && m.Format > current {
		return Result{From: m.Format, To: m.Format}, &TooNewError{Dir: dir, Found: m, Reader: current}
	}
	if ok && m.Format == current { // the usual start: nothing to write
		return Result{From: current, To: current}, nil
	}
	db, err := bolt.Open(path, 0o600, &openOptions)
	if err != nil {
		return Result{}, err
	}
	defer db.Close()
	var res Result
	err = db.Update(func(tx *bolt.Tx) error {
		m, ok, err := get(tx)
		if err != nil {
			return err
		}
		switch {
		case !exists:
			m = Meta{Format: current}
		case !ok:
			m = Meta{Format: 1}
		case m.Format > current: // changed since the read-only look
			return &TooNewError{Dir: dir, Found: m, Reader: current}
		}
		res.From = m.Format
		if !exists {
			res.From = 0
		}
		for f := m.Format; f < current; f++ {
			if err := migs[f-1](tx); err != nil {
				return fmt.Errorf("datafmt: migration %d to %d: %w", f, f+1, err)
			}
		}
		res.To, res.Stamped = current, true
		b, err := tx.CreateBucketIfNotExists(bFormat)
		if err != nil {
			return err
		}
		v, _ := json.Marshal(Meta{Format: current, App: app})
		return b.Put(kMeta, v)
	})
	if err != nil {
		return Result{}, err
	}
	return res, nil
}

// look reads the stamp of path read-only, writing nothing. A missing or
// empty (0-byte) file reports exists false: it counts as new.
func look(path string) (exists bool, m Meta, ok bool, err error) {
	st, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, m, false, nil
	}
	if err != nil {
		return false, m, false, err
	}
	if st.Size() == 0 {
		return false, m, false, nil
	}
	m, ok, err = Read(path)
	return true, m, ok, err
}

// Check refuses, with a *TooNewError, a file at path written by a format
// newer than current, without writing anything. exists is false for a
// missing or empty file. The offline admin commands call it before they open
// the file; PrepareDir calls it for every file before migrating any.
func Check(path, dir string, current int) (exists bool, err error) {
	exists, m, ok, err := look(path)
	if err == nil && ok && m.Format > current {
		err = &TooNewError{Dir: dir, Found: m, Reader: current}
	}
	return exists, err
}

// Read returns the stamp of the file at path (ok false if unversioned).
func Read(path string) (m Meta, ok bool, err error) {
	ro := openOptions
	ro.ReadOnly = true
	db, err := bolt.Open(path, 0o600, &ro)
	if err != nil {
		return m, false, err
	}
	defer db.Close()
	return read(db)
}

func read(db *bolt.DB) (m Meta, ok bool, err error) {
	err = db.View(func(tx *bolt.Tx) error { m, ok, err = get(tx); return err })
	return m, ok, err
}

func get(tx *bolt.Tx) (Meta, bool, error) {
	var m Meta
	b := tx.Bucket(bFormat)
	if b == nil {
		return m, false, nil
	}
	v := b.Get(kMeta)
	if v == nil {
		return m, false, nil
	}
	if err := json.Unmarshal(v, &m); err != nil || m.Format < 1 {
		return m, false, fmt.Errorf("datafmt: unreadable stamp %s", strconv.Quote(string(v)))
	}
	return m, true, nil
}

// Stamp overwrites the stamp of the file at path (tests and the upgrade
// test's downgrade check).
func Stamp(path string, m Meta) error {
	db, err := bolt.Open(path, 0o600, &openOptions)
	if err != nil {
		return err
	}
	defer db.Close()
	return db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(bFormat)
		if err != nil {
			return err
		}
		v, _ := json.Marshal(m)
		return b.Put(kMeta, v)
	})
}

// Files are the data directory's bbolt files and their migrations to Current.
// A format change adds a step to each list (an empty step where a file's
// layout did not change) and a CHANGELOG line (design §7.1).
var Files = []struct {
	Name       string
	Migrations []Migration
}{
	{"oauth.db", nil},   // OAuth, passkeys, owner sessions
	{"changes.db", nil}, // change tracker state and journal
}

// PrepareDir checks every file in Files first and refuses before writing
// anything if one is too new, so no pair is left half upgraded by a refusal.
// Then it runs Prepare on each, in order, and logs the format. A migration
// failure in a later file leaves the earlier ones migrated and the later one
// as it was; the next start resumes from there.
func PrepareDir(dir, app string, log *slog.Logger) error {
	for _, f := range Files {
		if _, err := Check(filepath.Join(dir, f.Name), dir, Current); err != nil {
			return err
		}
	}
	for _, f := range Files {
		res, err := Prepare(filepath.Join(dir, f.Name), dir, app, Current, f.Migrations)
		if err != nil {
			return err
		}
		log.Info("data format", "file", f.Name, "format", res.To, "from", res.From, "stamped", res.Stamped)
	}
	return nil
}
