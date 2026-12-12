package session

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestSession(t *testing.T) {
	m, _ := NewManager([]byte(strings.Repeat("k", 32)), time.Minute)
	now := time.Now()
	m.Now = func() time.Time { return now }
	w := httptest.NewRecorder()
	s := m.Issue(w)
	c := w.Result().Cookies()[0]
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Name != CookieName {
		t.Fatalf("cookie flags: %+v", c)
	}
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(c)
	got, ok := m.Get(req)
	if !ok || got.ID != s.ID || !m.CheckCSRF(got, m.CSRFToken(got)) || m.CheckCSRF(got, "x") {
		t.Fatal("valid session rejected")
	}
	// Tampered, wrong key, expired.
	bad := *c
	bad.Value = strings.Replace(c.Value, c.Value[:2], "ff", 1) + "x"
	r2 := httptest.NewRequest("GET", "/", nil)
	r2.AddCookie(&bad)
	if _, ok := m.Get(r2); ok {
		t.Fatal("tampered cookie accepted")
	}
	m2, _ := NewManager([]byte(strings.Repeat("z", 32)), time.Minute)
	if _, ok := m2.Get(req); ok {
		t.Fatal("cookie accepted under another key")
	}
	now = now.Add(2 * time.Minute)
	if _, ok := m.Get(req); ok {
		t.Fatal("expired session accepted")
	}
	if _, err := NewManager([]byte("short"), time.Minute); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestStoreRevoke(t *testing.T) {
	db, err := bolt.Open(filepath.Join(t.TempDir(), "s.db"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st, err := NewBoltStore(db)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := NewManager(bytes.Repeat([]byte("k"), 32), time.Hour)
	m.SetStore(st)
	issue := func() (*http.Request, Session) {
		rec := httptest.NewRecorder()
		s := m.Issue(rec)
		r := httptest.NewRequest("GET", "/", nil)
		for _, c := range rec.Result().Cookies() {
			r.AddCookie(c)
		}
		return r, s
	}
	r1, s1 := issue()
	r2, _ := issue()
	if _, ok := m.Get(r1); !ok {
		t.Fatal("fresh session invalid")
	}
	if err := m.Revoke(s1); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Get(r1); ok {
		t.Fatal("revoked session still valid")
	}
	if _, ok := m.Get(r2); !ok {
		t.Fatal("other session should survive Revoke")
	}
	if err := m.RevokeAll(); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Get(r2); ok {
		t.Fatal("session survived RevokeAll")
	}
	r3, _ := issue()
	if _, ok := m.Get(r3); !ok {
		t.Fatal("new session after RevokeAll should work")
	}
}

func TestNoStoreCannotRevoke(t *testing.T) {
	m, _ := NewManager(bytes.Repeat([]byte("k"), 32), time.Hour)
	if m.HasStore() || m.RevokeAll() != ErrNoStore || m.Revoke(Session{ID: "x"}) != ErrNoStore {
		t.Fatal("a store-less manager must report ErrNoStore")
	}
}
