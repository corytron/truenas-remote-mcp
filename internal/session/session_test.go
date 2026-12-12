package session

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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
