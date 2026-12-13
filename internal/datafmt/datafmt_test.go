package datafmt

import (
	"crypto/sha256"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"
)

func fileHash(t testing.TB, path string) [32]byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(b)
}

func legacyFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "x.db")
	db, err := bolt.Open(p, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	db.Update(func(tx *bolt.Tx) error {
		b, _ := tx.CreateBucketIfNotExists([]byte("data"))
		return b.Put([]byte("k"), []byte("v1"))
	})
	db.Close()
	return p
}

func TestNewFileStampedCurrent(t *testing.T) {
	p := filepath.Join(t.TempDir(), "new.db")
	res, err := Prepare(p, "/data", "v9", Current, nil)
	if err != nil || res.From != 0 || res.To != Current || !res.Stamped {
		t.Fatalf("%+v %v", res, err)
	}
	if m, ok, _ := Read(p); !ok || m != (Meta{Format: Current, App: "v9"}) {
		t.Fatalf("stamp %+v %v", m, ok)
	}
}

func TestUnversionedIsFormat1AndStampedOnce(t *testing.T) {
	p := legacyFile(t)
	res, err := Prepare(p, "/data", "v1", 1, nil)
	if err != nil || res.From != 1 || !res.Stamped {
		t.Fatalf("%+v %v", res, err)
	}
	h := fileHash(t, p)
	res, err = Prepare(p, "/data", "v2", 1, nil)
	if err != nil || res.Stamped {
		t.Fatalf("second start re-stamped: %+v %v", res, err)
	}
	if fileHash(t, p) != h {
		t.Fatal("a start at the same format changed the file")
	}
	if m, _, _ := Read(p); m.App != "v1" {
		t.Fatalf("stamp app %q, want the version that set the format", m.App)
	}
}

func TestTooNewRefusedAndUntouched(t *testing.T) {
	p := legacyFile(t)
	if err := Stamp(p, Meta{Format: 3, App: "v3.0.0"}); err != nil {
		t.Fatal(err)
	}
	h := fileHash(t, p)
	_, err := Prepare(p, "/data", "v1", 1, nil)
	var tn *TooNewError
	if !errors.As(err, &tn) {
		t.Fatalf("want TooNewError, got %v", err)
	}
	want := "data in /data was written by format 3 (app v3.0.0); this build reads up to 1: use that version or newer"
	if err.Error() != want {
		t.Fatalf("message:\n got %s\nwant %s", err, want)
	}
	if fileHash(t, p) != h {
		t.Fatal("refusal modified the file")
	}
}

// TestFakeMigrationOnceAndAtomic: a v1 to v2 step runs exactly once, and a
// failing step leaves data and stamp as they were.
func TestFakeMigrationOnceAndAtomic(t *testing.T) {
	p := legacyFile(t)
	runs := 0
	fail := true
	step := func(tx *bolt.Tx) error {
		runs++
		b := tx.Bucket([]byte("data"))
		if err := b.Put([]byte("k"), []byte("v2:"+string(b.Get([]byte("k"))))); err != nil {
			return err
		}
		if fail {
			return errors.New("boom")
		}
		return nil
	}
	if _, err := Prepare(p, "/data", "v2", 2, []Migration{step}); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("want failure, got %v", err)
	}
	if _, ok, _ := Read(p); ok {
		t.Fatal("failed migration left a stamp")
	}
	check := func(want string) {
		t.Helper()
		db, _ := bolt.Open(p, 0o600, &bolt.Options{ReadOnly: true})
		defer db.Close()
		db.View(func(tx *bolt.Tx) error {
			if got := string(tx.Bucket([]byte("data")).Get([]byte("k"))); got != want {
				t.Fatalf("data %q, want %q", got, want)
			}
			return nil
		})
	}
	check("v1")
	fail = false
	for i := 0; i < 3; i++ {
		if _, err := Prepare(p, "/data", "v2", 2, []Migration{step}); err != nil {
			t.Fatal(err)
		}
	}
	if runs != 2 {
		t.Fatalf("step ran %d times, want 2 (one failed, one committed)", runs)
	}
	check("v2:v1")
	if m, _, _ := Read(p); m.Format != 2 {
		t.Fatalf("stamp %+v", m)
	}
}

func TestEmptyFileIsNew(t *testing.T) {
	p := filepath.Join(t.TempDir(), "empty.db")
	os.WriteFile(p, nil, 0o600)
	res, err := Prepare(p, "/data", "v9", Current, nil)
	if err != nil || res.From != 0 || !res.Stamped {
		t.Fatalf("%+v %v", res, err)
	}
	if exists, err := Check(filepath.Join(t.TempDir(), "none.db"), "/data", Current); exists || err != nil {
		t.Fatalf("missing file: %v %v", exists, err)
	}
}

// TestPrepareDirRefusesBeforeWriting: a too-new second file stops the start
// before the first file is touched.
func TestPrepareDirRefusesBeforeWriting(t *testing.T) {
	dir := t.TempDir()
	first, second := filepath.Join(dir, Files[0].Name), filepath.Join(dir, Files[1].Name)
	for _, p := range []string{first, second} {
		db, _ := bolt.Open(p, 0o600, nil) // unversioned: would be stamped
		db.Close()
	}
	Stamp(second, Meta{Format: Current + 1, App: "v99"})
	h := fileHash(t, first)
	var tn *TooNewError
	if err := PrepareDir(dir, "v1", slog.New(slog.DiscardHandler)); !errors.As(err, &tn) {
		t.Fatalf("want TooNewError, got %v", err)
	}
	if fileHash(t, first) != h {
		t.Fatal("the first file was written although the second was refused")
	}
}

func TestMigrationCountChecked(t *testing.T) {
	if _, err := Prepare(filepath.Join(t.TempDir(), "x.db"), "/data", "v", 3, nil); err == nil {
		t.Fatal("want an error for a short migration list")
	}
}
