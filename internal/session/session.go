// Package session issues the signed owner-session cookie used by the
// authorization server's browser-facing paths (design §3.3, §3.5).
//
// The cookie carries a random session ID and an expiry, authenticated with
// HMAC-SHA256. It is Secure, HttpOnly and SameSite=Lax, with a short TTL, and
// has no Domain attribute (the __Host- prefix enforces that in browsers).
//
// With a Store set (SetStore), a session is also valid only while its ID is in
// the server-side set, so Revoke and RevokeAll really end sessions (issue #20
// item 9); without one the cookie alone decides (tests, tools).
package session

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// CookieName is the session cookie's name.
const CookieName = "__Host-trmcp_session"

// Session is a validated owner session.
type Session struct {
	ID      string
	Expires time.Time
}

// Store is the server-side set of live session IDs.
type Store interface {
	// Put stores id until exp; now is the manager's clock (for pruning).
	Put(id string, exp, now time.Time) error
	// Has reports whether id is live at now.
	Has(id string, now time.Time) (bool, error)
	Delete(id string) error
	DeleteAll() error
}

// Manager signs and verifies session cookies.
type Manager struct {
	key   []byte
	ttl   time.Duration
	store Store
	// Now is replaceable in tests.
	Now func() time.Time
}

// NewManager returns a Manager. key must be at least 32 bytes of secret
// material; ttl is the session lifetime (keep it short).
func NewManager(key []byte, ttl time.Duration) (*Manager, error) {
	if len(key) < 32 {
		return nil, errors.New("session: key must be at least 32 bytes")
	}
	if ttl <= 0 {
		return nil, errors.New("session: ttl must be positive")
	}
	return &Manager{key: append([]byte(nil), key...), ttl: ttl, Now: time.Now}, nil
}

// SetStore makes sessions server-side revocable. Call it before serving.
func (m *Manager) SetStore(st Store) { m.store = st }

// ErrNoStore means the Manager has no server-side session set, so sessions
// cannot be revoked.
var ErrNoStore = errors.New("session: no server-side store; revocation unavailable")

// HasStore reports whether sessions are server-side revocable.
func (m *Manager) HasStore() bool { return m.store != nil }

// Revoke ends one session server-side.
func (m *Manager) Revoke(s Session) error {
	if m.store == nil {
		return ErrNoStore
	}
	return m.store.Delete(s.ID)
}

// RevokeAll ends every session ("sign out everywhere").
func (m *Manager) RevokeAll() error {
	if m.store == nil {
		return ErrNoStore
	}
	return m.store.DeleteAll()
}

func (m *Manager) mac(parts ...string) []byte {
	h := hmac.New(sha256.New, m.key)
	h.Write([]byte(strings.Join(parts, "|")))
	return h.Sum(nil)
}

// Issue creates a new session and sets its cookie on w. If the store refuses
// the session it sets no cookie and returns the zero Session (empty ID).
func (m *Manager) Issue(w http.ResponseWriter) Session {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("session: crypto/rand failed: " + err.Error())
	}
	s := Session{ID: hex.EncodeToString(b[:]), Expires: m.Now().Add(m.ttl).Truncate(time.Second)}
	if m.store != nil {
		if err := m.store.Put(s.ID, s.Expires, m.Now()); err != nil {
			return Session{}
		}
	}
	exp := strconv.FormatInt(s.Expires.Unix(), 10)
	val := s.ID + "." + exp + "." + base64.RawURLEncoding.EncodeToString(m.mac("session", s.ID, exp))
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: val, Path: "/", Expires: s.Expires,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
	return s
}

// Clear expires the session cookie.
func (m *Manager) Clear(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
}

// Get returns the valid, unexpired session carried by r.
func (m *Manager) Get(r *http.Request) (Session, bool) {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return Session{}, false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 3 {
		return Session{}, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || subtle.ConstantTimeCompare(sig, m.mac("session", parts[0], parts[1])) != 1 {
		return Session{}, false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || !m.Now().Before(time.Unix(exp, 0)) {
		return Session{}, false
	}
	if m.store != nil {
		if ok, err := m.store.Has(parts[0], m.Now()); err != nil || !ok {
			return Session{}, false
		}
	}
	return Session{ID: parts[0], Expires: time.Unix(exp, 0)}, true
}

// CSRFToken returns the anti-CSRF token for s, for a hidden form field.
func (m *Manager) CSRFToken(s Session) string {
	return base64.RawURLEncoding.EncodeToString(m.mac("csrf", s.ID))
}

// CheckCSRF reports whether tok is s's CSRF token.
func (m *Manager) CheckCSRF(s Session, tok string) bool {
	return subtle.ConstantTimeCompare([]byte(tok), []byte(m.CSRFToken(s))) == 1
}
