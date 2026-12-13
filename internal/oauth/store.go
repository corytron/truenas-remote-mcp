package oauth

import (
	"errors"
	"sync"
	"time"
)

// CodeRecord is a pending authorization code (hash only), bound to the
// client, redirect, PKCE challenge and resource (design §3.3).
type CodeRecord struct {
	Hash        string
	FamilyID    string // the family the exchange will create
	ClientID    string
	RedirectURI string
	Challenge   string
	Resource    string
	Scope       string
	Expires     time.Time
	Used        bool
	// Revoked is set when the code was replayed: the grant it creates (or
	// created) must not survive.
	Revoked bool
}

// AccessRecord is an access token (hash only).
type AccessRecord struct {
	Hash     string
	FamilyID string
	ClientID string
	Audience string
	Scope    string
	Expires  time.Time
}

// RefreshRecord is a refresh token (hash only). Rotated-out tokens stay with
// Used set, so presenting one is detected as reuse.
type RefreshRecord struct {
	Hash     string
	FamilyID string
	Used     bool
	UsedAt   time.Time
}

// Family is one authorization grant: a chain of rotating refresh tokens and
// their access tokens. It is the unit the owner lists and revokes (§3.4).
type Family struct {
	ID           string
	ClientID     string
	ClientOrigin string // host of the client_id URL
	Scope        string
	Resource     string
	Created      time.Time
	LastUsed     time.Time
	LastIP       string
}

// ErrCodeRevoked means the authorization code was replayed.
var ErrCodeRevoked = errors.New("oauth: authorization code revoked")

// RotateResult is the outcome of RotateRefresh.
type RotateResult int

const (
	// RotateOK means the old token was consumed and the new records stored.
	RotateOK RotateResult = iota
	// RotateUnknown means no such refresh token (or its family is gone).
	RotateUnknown
	// RotateReuse means the token had already been rotated out; the whole
	// family has been revoked.
	RotateReuse
)

// Store persists authorization state. Implementations must make TakeCode and
// RotateRefresh atomic. Only hashes of secrets ever reach a Store.
type Store interface {
	PutCode(CodeRecord) error
	// TakeCode marks the code used and returns it. reused reports that it was
	// already used before this call.
	TakeCode(hash string) (rec CodeRecord, found, reused bool, err error)
	// PutGrant atomically stores a new family with its first refresh and
	// access token, unless the code it came from was replayed meanwhile, in
	// which case it stores nothing and returns ErrCodeRevoked.
	PutGrant(codeHash string, f Family, r RefreshRecord, a AccessRecord) error
	GetRefresh(hash string) (RefreshRecord, bool, error)
	// RotateRefresh atomically consumes oldHash, stores next and acc, and
	// updates the family's last-used time and IP. Presenting a token that
	// was already rotated out is reuse, which deletes the family and all its
	// tokens, unless less than grace ago (the server passes 0: duplicates are
	// answered from its in-memory replay cache and never reach the store).
	RotateRefresh(oldHash string, next RefreshRecord, acc AccessRecord, now time.Time, ip string, grace time.Duration) (RotateResult, error)
	GetAccess(hash string) (AccessRecord, bool, error)
	ListFamilies() ([]Family, error)
	// RevokeFamily deletes the family and every token in it.
	RevokeFamily(id string) (bool, error)
	// DeleteCodes drops every pending authorization code.
	DeleteCodes() error
	// Purge drops expired codes and access tokens.
	Purge(now time.Time) error
	Close() error
}

// MemStore is an in-memory Store for tests.
type MemStore struct {
	mu       sync.Mutex
	codes    map[string]CodeRecord
	access   map[string]AccessRecord
	refresh  map[string]RefreshRecord
	families map[string]Family
}

// NewMemStore returns an empty in-memory store.
func NewMemStore() *MemStore {
	return &MemStore{
		codes: map[string]CodeRecord{}, access: map[string]AccessRecord{},
		refresh: map[string]RefreshRecord{}, families: map[string]Family{},
	}
}

func (m *MemStore) PutCode(c CodeRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.codes[c.Hash] = c
	return nil
}

func (m *MemStore) TakeCode(hash string) (CodeRecord, bool, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.codes[hash]
	if !ok {
		return CodeRecord{}, false, false, nil
	}
	reused := c.Used
	c.Used = true
	if reused {
		c.Revoked = true
		m.revokeLocked(c.FamilyID)
	}
	m.codes[hash] = c
	return c, true, reused, nil
}

func (m *MemStore) PutGrant(codeHash string, f Family, r RefreshRecord, a AccessRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.codes[codeHash]; ok && c.Revoked {
		return ErrCodeRevoked
	}
	m.families[f.ID] = f
	m.refresh[r.Hash] = r
	m.access[a.Hash] = a
	return nil
}

func (m *MemStore) GetRefresh(hash string) (RefreshRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.refresh[hash]
	return r, ok, nil
}

func (m *MemStore) revokeLocked(id string) bool {
	_, ok := m.families[id]
	delete(m.families, id)
	for h, r := range m.refresh {
		if r.FamilyID == id {
			delete(m.refresh, h)
		}
	}
	for h, a := range m.access {
		if a.FamilyID == id {
			delete(m.access, h)
		}
	}
	return ok
}

func (m *MemStore) RotateRefresh(oldHash string, next RefreshRecord, acc AccessRecord, now time.Time, ip string, grace time.Duration) (RotateResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, ok := m.refresh[oldHash]
	if !ok {
		return RotateUnknown, nil
	}
	if old.Used && (grace <= 0 || now.Sub(old.UsedAt) > grace) { // no grace: any reuse revokes, whatever the clock (#50)
		m.revokeLocked(old.FamilyID)
		return RotateReuse, nil
	}
	f, ok := m.families[old.FamilyID]
	if !ok {
		return RotateUnknown, nil
	}
	if !old.Used {
		old.Used, old.UsedAt = true, now
		m.refresh[oldHash] = old
	}
	m.refresh[next.Hash] = next
	m.access[acc.Hash] = acc
	f.LastUsed, f.LastIP = now, ip
	m.families[f.ID] = f
	return RotateOK, nil
}

func (m *MemStore) GetAccess(hash string) (AccessRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.access[hash]
	return a, ok, nil
}

func (m *MemStore) ListFamilies() ([]Family, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Family, 0, len(m.families))
	for _, f := range m.families {
		out = append(out, f)
	}
	return out, nil
}

func (m *MemStore) RevokeFamily(id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.revokeLocked(id), nil
}

func (m *MemStore) Purge(now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for h, c := range m.codes {
		if now.After(c.Expires) {
			delete(m.codes, h)
		}
	}
	for h, a := range m.access {
		if now.After(a.Expires) {
			delete(m.access, h)
		}
	}
	return nil
}

func (m *MemStore) DeleteCodes() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.codes = map[string]CodeRecord{}
	return nil
}

func (m *MemStore) Close() error { return nil }
