// Package passkey is the owner's WebAuthn sign-in (design §3.5, D3, D9, D10):
// a single owner, discoverable credentials with user verification required,
// credentials in the shared bbolt file, and enrolment of the first passkey only
// with a one-time setup code printed to the log.
//
// It implements oauth.OwnerAuthenticator (and oauth.OwnerRoutes). Login CSRF
// is closed by binding every ceremony to a short-lived __Host- cookie: the
// challenge lives server-side keyed by the hash of that cookie, so an
// assertion made for another browser's challenge is refused, and each
// challenge is single-use.
package passkey

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	bolt "go.etcd.io/bbolt"

	"github.com/corytron/truenas-remote-mcp/internal/termqr"
	"github.com/corytron/truenas-remote-mcp/internal/web"

	"github.com/corytron/truenas-remote-mcp/internal/oauth"
	"github.com/corytron/truenas-remote-mcp/internal/session"
)

// PreauthCookiePrefix starts the name of the short-lived cookie that binds a
// ceremony to a browser. Each ceremony gets its own cookie (prefix + id) so
// several sign-in tabs work independently; the id travels in CeremonyHeader.
const PreauthCookiePrefix = "__Host-trmcp_pa_"

// CeremonyHeader carries the ceremony id from the options response to the
// finish request.
const CeremonyHeader = "X-Ceremony"

var ceremonyID = regexp.MustCompile(`^[0-9a-f]{16}$`)

var (
	bCreds = []byte("passkeys")
	bSetup = []byte("passkey_setup")
	// ownerHandle is the fixed WebAuthn user handle of the single owner.
	ownerHandle = []byte("truenas-remote-mcp/owner")
)

const (
	// maxSetupFails is only a global backstop; guessing is limited per IP by
	// the rate limiter on /login/, and 80 bits make it hopeless anyway.
	maxSetupFails = 1000
	maxCeremonies = 4096 // pending ceremonies overall
	maxPerIP      = 8    // pending ceremonies per client IP
	maxBody       = 64 << 10
)

// Config configures an Authenticator.
type Config struct {
	RPID     string // the public hostname, e.g. mcp.example.net
	Origin   string // https://mcp.example.net
	RPName   string // shown by the authenticator; default "truenas-remote-mcp"
	Sessions *session.Manager
	Log      *slog.Logger
	Now      func() time.Time
	// SetupTTL is the one-time setup code's lifetime (default 15 min).
	SetupTTL time.Duration
	// CeremonyTTL is how long a challenge lives (default 2 min); the
	// authenticator timeout is set to the same.
	CeremonyTTL time.Duration
	// StepUpTTL is how fresh a passkey assertion must be to add a passkey
	// (default 2 min).
	StepUpTTL time.Duration
	// CodeOut receives the one-time setup code as plain text (default
	// os.Stderr). It is deliberately not a structured log field.
	CodeOut io.Writer
	// Site is the shared page layout's data (version, host); nil renders a
	// plain layout.
	Site *web.Site
	// ClientIP returns the client IP for per-IP quotas (wire the oauth rate
	// limiter's ClientIP); default is the TCP peer.
	ClientIP func(*http.Request) string
}

// Authenticator is the passkey OwnerAuthenticator.
type Authenticator struct {
	cfg Config
	wa  *webauthn.WebAuthn
	db  *bolt.DB
	log *slog.Logger

	mu     sync.Mutex
	pend   map[string]*ceremony // key: hex SHA-256 of the pre-auth cookie value
	stepUp map[string]time.Time // session ID -> last fresh passkey assertion
}

type ceremony struct {
	kind     string // "login", "setup" or "add"
	sd       webauthn.SessionData
	returnTo string
	codeHash string // setup: the verified code's hash
	session  string // add, reauth: the signed-in session that started it
	ip       string
	expires  time.Time
}

// New returns an Authenticator storing credentials in db (the shared bbolt
// file, oauth.BoltStore.DB()). If no credential exists yet it issues a setup
// code and logs it.
func New(cfg Config, db *bolt.DB) (*Authenticator, error) {
	if cfg.Sessions == nil || db == nil {
		return nil, errors.New("passkey: Sessions and db are required")
	}
	if !cfg.Sessions.HasStore() {
		return nil, errors.New("passkey: Sessions needs a server-side store (SetStore) so sign-out can revoke")
	}
	if cfg.RPName == "" {
		cfg.RPName = "truenas-remote-mcp"
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.SetupTTL == 0 {
		cfg.SetupTTL = 15 * time.Minute
	}
	if cfg.CeremonyTTL == 0 {
		cfg.CeremonyTTL = 2 * time.Minute
	}
	if cfg.StepUpTTL == 0 {
		cfg.StepUpTTL = 2 * time.Minute
	}
	if cfg.CodeOut == nil {
		cfg.CodeOut = os.Stderr
	}
	if cfg.ClientIP == nil {
		cfg.ClientIP = func(r *http.Request) string {
			h, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				return r.RemoteAddr
			}
			return h
		}
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	to := webauthn.TimeoutConfig{Enforce: true, Timeout: cfg.CeremonyTTL, TimeoutUVD: cfg.CeremonyTTL}
	wa, err := webauthn.New(&webauthn.Config{RPID: cfg.RPID, RPDisplayName: cfg.RPName, RPOrigins: []string{cfg.Origin},
		Timeouts: webauthn.TimeoutsConfig{Login: to, Registration: to}})
	if err != nil {
		return nil, fmt.Errorf("passkey: %w", err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bCreds, bSetup} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	a := &Authenticator{cfg: cfg, wa: wa, db: db, log: cfg.Log, pend: map[string]*ceremony{}, stepUp: map[string]time.Time{}}
	if !a.HasCredential() {
		if _, err := a.IssueSetupCode(); err != nil {
			return nil, err
		}
	}
	return a, nil
}

// ---- credentials ----

// credRec is a stored credential with the metadata /sessions shows.
type credRec struct {
	Cred     webauthn.Credential
	Created  time.Time
	LastUsed time.Time
}

type owner struct{ creds []webauthn.Credential }

func (owner) WebAuthnID() []byte                           { return ownerHandle }
func (owner) WebAuthnName() string                         { return "owner" }
func (owner) WebAuthnDisplayName() string                  { return "Owner" }
func (o owner) WebAuthnCredentials() []webauthn.Credential { return o.creds }

func (a *Authenticator) loadRecs() ([]credRec, error) {
	var out []credRec
	err := a.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bCreds).ForEach(func(_, v []byte) error {
			var r credRec
			if err := json.Unmarshal(v, &r); err != nil {
				return err
			}
			out = append(out, r)
			return nil
		})
	})
	return out, err
}

func (a *Authenticator) load() (owner, error) {
	recs, err := a.loadRecs()
	var o owner
	for _, r := range recs {
		o.creds = append(o.creds, r.Cred)
	}
	return o, err
}

// HasCredential reports whether any passkey is enrolled.
func (a *Authenticator) HasCredential() bool {
	n := 0
	_ = a.db.View(func(tx *bolt.Tx) error { n = tx.Bucket(bCreds).Stats().KeyN; return nil })
	return n > 0
}

// addCred stores a new credential; an existing credential ID is refused, never
// overwritten.
func (a *Authenticator) addCred(tx *bolt.Tx, c *webauthn.Credential) error {
	if tx.Bucket(bCreds).Get(c.ID) != nil {
		return errors.New("credential ID already registered")
	}
	b, err := json.Marshal(credRec{Cred: *c, Created: a.cfg.Now(), LastUsed: a.cfg.Now()})
	if err != nil {
		return err
	}
	return tx.Bucket(bCreds).Put(c.ID, b)
}

// touchCred saves c's new sign count and flags after a successful assertion.
func (a *Authenticator) touchCred(c *webauthn.Credential) error {
	return a.db.Update(func(tx *bolt.Tx) error {
		var r credRec
		v := tx.Bucket(bCreds).Get(c.ID)
		if v == nil || json.Unmarshal(v, &r) != nil {
			return errors.New("unknown credential")
		}
		r.Cred, r.LastUsed = *c, a.cfg.Now()
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		return tx.Bucket(bCreds).Put(c.ID, b)
	})
}

// PasskeyInfo is what /sessions shows for one passkey.
type PasskeyInfo = oauth.PasskeyInfo

// ListPasskeys lists enrolled passkeys, oldest first.
func (a *Authenticator) ListPasskeys() ([]PasskeyInfo, error) {
	recs, err := a.loadRecs()
	if err != nil {
		return nil, err
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].Created.Before(recs[j].Created) })
	out := make([]PasskeyInfo, len(recs))
	for i, r := range recs {
		id := base64.RawURLEncoding.EncodeToString(r.Cred.ID)
		short := id
		if len(short) > 8 {
			short = short[:8]
		}
		out[i] = PasskeyInfo{ID: id, ShortID: short, Created: r.Created, LastUsed: r.LastUsed, Backup: r.Cred.Flags.BackupEligible}
	}
	return out, nil
}

// RemovePasskey deletes a passkey by its base64url ID. The last one cannot be
// removed here (use the `passkey reset` command).
func (a *Authenticator) RemovePasskey(id string) error {
	raw, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil || len(raw) == 0 {
		return errors.New("bad credential ID")
	}
	err = a.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bCreds)
		if b.Get(raw) == nil {
			return errors.New("no such passkey")
		}
		if b.Stats().KeyN <= 1 {
			return errors.New("refusing to remove the last passkey")
		}
		return b.Delete(raw)
	})
	if err == nil {
		a.log.Warn("passkey: credential removed")
	}
	return err
}

// Reset wipes every passkey and any setup code in db, so that the next start
// issues a new setup code. The CLI `passkey reset` calls it (with the owner
// sessions cleared by the caller).
func Reset(db *bolt.DB) error {
	return db.Update(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{bCreds, bSetup} {
			if tx.Bucket(name) != nil {
				if err := tx.DeleteBucket(name); err != nil {
					return err
				}
			}
			if _, err := tx.CreateBucket(name); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- setup code ----

type setupRec struct {
	Hash    string
	Expires time.Time
	Fails   int
}

func hashCode(code string) string {
	code = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(code))
	h := sha256.Sum256([]byte(code))
	return hex.EncodeToString(h[:])
}

// IssueSetupCode creates a new one-time setup code (replacing any earlier
// one), stores only its hash, writes the code once to CodeOut as plain text
// (never to the structured log), and returns it. It refuses once a credential
// exists.
func (a *Authenticator) IssueSetupCode() (string, error) {
	var raw [10]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	s := base32.StdEncoding.EncodeToString(raw[:]) // 16 chars, 80 bits
	code := s[0:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:16]
	rec := setupRec{Hash: hashCode(code), Expires: a.cfg.Now().Add(a.cfg.SetupTTL)}
	err := a.db.Update(func(tx *bolt.Tx) error {
		if tx.Bucket(bCreds).Stats().KeyN > 0 {
			return errors.New("passkey: a credential already exists")
		}
		b, _ := json.Marshal(rec)
		return tx.Bucket(bSetup).Put([]byte("code"), b)
	})
	if err != nil {
		return "", err
	}
	fmt.Fprintf(a.cfg.CodeOut, "passkey: no passkey enrolled. One-time setup code (valid %s): %s\n", a.cfg.SetupTTL, code)
	a.printSetupLink(code)
	a.log.Warn("passkey: no passkey enrolled; a one-time setup code was written to stderr")
	return code, nil
}

// checkSetup verifies code inside tx. A wrong code is counted only as a
// global backstop; per-IP limiting is the rate limiter's job. It does not
// consume a right code.
func (a *Authenticator) checkSetup(tx *bolt.Tx, code string) (hash string, err error) {
	if tx.Bucket(bCreds).Stats().KeyN > 0 {
		return "", errors.New("enrolment is closed")
	}
	v := tx.Bucket(bSetup).Get([]byte("code"))
	var rec setupRec
	if v == nil || json.Unmarshal(v, &rec) != nil {
		return "", errors.New("no setup code is active")
	}
	if !a.cfg.Now().Before(rec.Expires) {
		_ = tx.Bucket(bSetup).Delete([]byte("code"))
		return "", errors.New("setup code expired")
	}
	h := hashCode(code)
	if subtle.ConstantTimeCompare([]byte(h), []byte(rec.Hash)) != 1 {
		rec.Fails++
		if rec.Fails >= maxSetupFails {
			a.log.Warn("passkey: setup code burned after too many wrong guesses")
			_ = tx.Bucket(bSetup).Delete([]byte("code"))
		} else {
			b, _ := json.Marshal(rec)
			_ = tx.Bucket(bSetup).Put([]byte("code"), b)
		}
		return "", errors.New("wrong setup code")
	}
	return h, nil
}

// ---- ceremonies ----

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("passkey: crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}

func ceremonyKey(v string) string {
	h := sha256.Sum256([]byte(v))
	return hex.EncodeToString(h[:])
}

func (a *Authenticator) cookie(id, val string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: PreauthCookiePrefix + id, Value: val, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode}
}

// start stores c bound to a fresh pre-auth cookie set on w and returns the
// ceremony id (also set in CeremonyHeader). Quotas are per client IP, and a
// caller can only displace its own oldest ceremonies, never another IP's.
func (a *Authenticator) start(w http.ResponseWriter, r *http.Request, c *ceremony) bool {
	id, val := randHex(8), randHex(32)
	now := a.cfg.Now()
	c.expires = now.Add(a.cfg.CeremonyTTL)
	c.ip = a.cfg.ClientIP(r)
	a.mu.Lock()
	for k, o := range a.pend {
		if !now.Before(o.expires) {
			delete(a.pend, k)
		}
	}
	mine, oldest := 0, ""
	for k, o := range a.pend {
		if o.ip == c.ip {
			mine++
			if oldest == "" || o.expires.Before(a.pend[oldest].expires) {
				oldest = k
			}
		}
	}
	if mine >= maxPerIP {
		delete(a.pend, oldest)
	}
	if len(a.pend) >= maxCeremonies {
		a.mu.Unlock()
		return false
	}
	a.pend[ceremonyKey(val)] = c
	a.mu.Unlock()
	http.SetCookie(w, a.cookie(id, val, int(a.cfg.CeremonyTTL/time.Second)))
	w.Header().Set(CeremonyHeader, id)
	return true
}

// take removes and returns the ceremony bound to the pre-auth cookie named
// by r's CeremonyHeader, if it is of one of kinds and unexpired. It is
// single-use: a second take fails.
func (a *Authenticator) take(w http.ResponseWriter, r *http.Request, kinds ...string) (*ceremony, error) {
	id := r.Header.Get(CeremonyHeader)
	if !ceremonyID.MatchString(id) {
		return nil, errors.New("no ceremony id")
	}
	ck, err := r.Cookie(PreauthCookiePrefix + id)
	if err != nil || ck.Value == "" {
		return nil, errors.New("no pre-auth cookie")
	}
	http.SetCookie(w, a.cookie(id, "", -1))
	k := ceremonyKey(ck.Value)
	a.mu.Lock()
	c := a.pend[k]
	delete(a.pend, k)
	a.mu.Unlock()
	if c == nil {
		return nil, errors.New("unknown or used challenge")
	}
	if !a.cfg.Now().Before(c.expires) {
		return nil, errors.New("challenge expired")
	}
	for _, kind := range kinds {
		if c.kind == kind {
			return c, nil
		}
	}
	return nil, errors.New("wrong ceremony")
}

func jsonBody(w http.ResponseWriter, r *http.Request) error {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		return errors.New("content type must be application/json")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	return nil
}

// ---- OwnerAuthenticator ----

// SignedIn reports whether r carries a valid owner session.
func (a *Authenticator) SignedIn(r *http.Request) (session.Session, bool) {
	return a.cfg.Sessions.Get(r)
}

// newSession ends the browser's previous session (if any), issues a fresh
// one, and marks it as just passkey-verified.
func (a *Authenticator) newSession(w http.ResponseWriter, r *http.Request) error {
	if old, ok := a.cfg.Sessions.Get(r); ok {
		_ = a.cfg.Sessions.Revoke(old)
	}
	s := a.cfg.Sessions.Issue(w)
	if s.ID == "" {
		return errors.New("could not create session")
	}
	a.markStepUp(s.ID)
	return nil
}

func (a *Authenticator) markStepUp(id string) {
	now := a.cfg.Now()
	a.mu.Lock()
	for k, t := range a.stepUp {
		if now.Sub(t) > a.cfg.StepUpTTL {
			delete(a.stepUp, k)
		}
	}
	a.stepUp[id] = now
	a.mu.Unlock()
}

func (a *Authenticator) freshStepUp(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	t, ok := a.stepUp[id]
	return ok && a.cfg.Now().Sub(t) <= a.cfg.StepUpTTL
}

// assert verifies the assertion in r against c's challenge and saves the new
// counter. A sign-count regression is refused.
func (a *Authenticator) assert(r *http.Request, c *ceremony) error {
	o, err := a.load()
	if err != nil || len(o.creds) == 0 {
		return errors.New("no credentials")
	}
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		if !bytes.Equal(userHandle, ownerHandle) {
			return nil, errors.New("unknown user handle")
		}
		return o, nil
	}
	cred, err := a.wa.FinishDiscoverableLogin(handler, c.sd, r)
	if err != nil {
		return fmt.Errorf("assertion: %w", err)
	}
	if cred.Authenticator.CloneWarning {
		a.log.Error("passkey: sign count regression; credential may be cloned, sign-in refused")
		return errors.New("sign count regression")
	}
	return a.touchCred(cred)
}

// Finish completes a passkey sign-in (POST /login/finish): the assertion must
// answer the challenge bound to this browser's pre-auth cookie, which is
// consumed whatever the outcome.
func (a *Authenticator) Finish(w http.ResponseWriter, r *http.Request) (string, error) {
	if err := jsonBody(w, r); err != nil {
		return "", err
	}
	c, err := a.take(w, r, "login")
	if err != nil {
		return "", err
	}
	if err := a.assert(r, c); err != nil {
		return "", err
	}
	if err := a.newSession(w, r); err != nil {
		return "", err
	}
	return c.returnTo, nil
}

// localPath keeps only plain local paths, else "/".
func localPath(to string) string {
	if to == "" || len(to) > 2048 || to[0] != '/' || strings.HasPrefix(to, "//") ||
		strings.ContainsFunc(to, func(r rune) bool { return r < 0x20 || r == 0x7f || r == '\\' }) {
		return "/"
	}
	return to
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, msg, status)
}

func (a *Authenticator) regOptions(o owner) []webauthn.RegistrationOption {
	var excl []protocol.CredentialDescriptor
	for _, c := range o.creds {
		excl = append(excl, c.Descriptor())
	}
	return []webauthn.RegistrationOption{
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementPreferred,
			RequireResidentKey: protocol.ResidentKeyNotRequired(),
			UserVerification:   protocol.VerificationRequired,
		}),
		webauthn.WithExclusions(excl),
	}
}

// ---- routes ----

// Routes serves everything under /login/ except POST /login/finish (which
// the oauth server routes to Finish). Mount at "/login/".
func (a *Authenticator) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /login/passkey.js", a.handleJS)
	mux.HandleFunc("POST /login/options", a.handleLoginOptions)
	mux.HandleFunc("POST /login/register/options", a.handleSetupOptions)
	mux.HandleFunc("POST /login/register/finish", a.handleRegisterFinish)
	mux.HandleFunc("GET /login/add", a.handleAddPage)
	mux.HandleFunc("POST /login/add/options", a.handleAddOptions)
	mux.HandleFunc("POST /login/reauth/options", a.handleReauthOptions)
	mux.HandleFunc("POST /login/reauth/finish", a.handleReauthFinish)
	return mux
}

func (a *Authenticator) beginLogin(w http.ResponseWriter, r *http.Request, c *ceremony) {
	opts, sd, err := a.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal error")
		return
	}
	c.sd = *sd
	if !a.start(w, r, c) {
		fail(w, http.StatusServiceUnavailable, "busy, try again shortly")
		return
	}
	writeJSON(w, opts)
}

func (a *Authenticator) handleLoginOptions(w http.ResponseWriter, r *http.Request) {
	var in struct{ ReturnTo string }
	if err := jsonBody(w, r); err != nil || json.NewDecoder(r.Body).Decode(&in) != nil {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	if !a.HasCredential() {
		fail(w, http.StatusConflict, "no passkey enrolled")
		return
	}
	a.beginLogin(w, r, &ceremony{kind: "login", returnTo: localPath(in.ReturnTo)})
}

// ownerCSRF returns the signed-in session when r also carries its CSRF header.
func (a *Authenticator) ownerCSRF(r *http.Request) (session.Session, bool) {
	sess, ok := a.cfg.Sessions.Get(r)
	if !ok || !a.cfg.Sessions.CheckCSRF(sess, r.Header.Get("X-CSRF-Token")) {
		return session.Session{}, false
	}
	return sess, true
}

func (a *Authenticator) handleReauthOptions(w http.ResponseWriter, r *http.Request) {
	sess, ok := a.ownerCSRF(r)
	if !ok {
		fail(w, http.StatusForbidden, "sign in and CSRF token required")
		return
	}
	if err := jsonBody(w, r); err != nil {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	a.beginLogin(w, r, &ceremony{kind: "reauth", session: sess.ID})
}

func (a *Authenticator) handleReauthFinish(w http.ResponseWriter, r *http.Request) {
	sess, ok := a.ownerCSRF(r)
	if !ok {
		fail(w, http.StatusForbidden, "sign in and CSRF token required")
		return
	}
	if err := jsonBody(w, r); err != nil {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	c, err := a.take(w, r, "reauth")
	if err == nil && c.session != sess.ID {
		err = errors.New("ceremony belongs to another session")
	}
	if err == nil {
		err = a.assert(r, c)
	}
	if err != nil {
		a.log.Info("passkey: reauth refused", "err", err)
		fail(w, http.StatusForbidden, "reauth refused")
		return
	}
	a.markStepUp(sess.ID)
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *Authenticator) handleSetupOptions(w http.ResponseWriter, r *http.Request) {
	var in struct{ Code, ReturnTo string }
	if err := jsonBody(w, r); err != nil || json.NewDecoder(r.Body).Decode(&in) != nil {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	var h string
	var cerr error
	uerr := a.db.Update(func(tx *bolt.Tx) error {
		h, cerr = a.checkSetup(tx, in.Code)
		return nil // commit the failure counter even when the code is wrong
	})
	if uerr != nil || cerr != nil {
		a.log.Info("passkey: setup code refused", "err", cerr)
		fail(w, http.StatusForbidden, "setup code refused")
		return
	}
	creation, sd, err := a.wa.BeginRegistration(owner{}, a.regOptions(owner{})...)
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !a.start(w, r, &ceremony{kind: "setup", sd: *sd, returnTo: localPath(in.ReturnTo), codeHash: h}) {
		fail(w, http.StatusServiceUnavailable, "busy, try again shortly")
		return
	}
	writeJSON(w, creation)
}

func (a *Authenticator) handleAddOptions(w http.ResponseWriter, r *http.Request) {
	sess, ok := a.ownerCSRF(r)
	if !ok {
		fail(w, http.StatusForbidden, "sign in and CSRF token required")
		return
	}
	if !a.freshStepUp(sess.ID) {
		fail(w, http.StatusForbidden, "a passkey assertion within the last 2 minutes is required")
		return
	}
	if err := jsonBody(w, r); err != nil {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	o, err := a.load()
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal error")
		return
	}
	creation, sd, err := a.wa.BeginRegistration(o, a.regOptions(o)...)
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !a.start(w, r, &ceremony{kind: "add", sd: *sd, returnTo: "/sessions", session: sess.ID}) {
		fail(w, http.StatusServiceUnavailable, "busy, try again shortly")
		return
	}
	writeJSON(w, creation)
}

func (a *Authenticator) handleRegisterFinish(w http.ResponseWriter, r *http.Request) {
	if err := jsonBody(w, r); err != nil {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	c, err := a.take(w, r, "setup", "add")
	if err != nil {
		a.log.Info("passkey: registration refused", "err", err)
		fail(w, http.StatusForbidden, "registration refused")
		return
	}
	o := owner{}
	if c.kind == "add" {
		sess, ok := a.ownerCSRF(r)
		if !ok || sess.ID != c.session || !a.freshStepUp(sess.ID) {
			fail(w, http.StatusForbidden, "sign in, CSRF token and a recent passkey assertion required")
			return
		}
		if o, err = a.load(); err != nil {
			fail(w, http.StatusInternalServerError, "internal error")
			return
		}
	}
	cred, err := a.wa.FinishRegistration(o, c.sd, r)
	if err != nil {
		a.log.Info("passkey: registration failed", "err", err)
		fail(w, http.StatusBadRequest, "registration failed")
		return
	}
	err = a.db.Update(func(tx *bolt.Tx) error {
		if c.kind == "setup" {
			// Re-verify and consume the code, and close enrolment, atomically.
			v := tx.Bucket(bSetup).Get([]byte("code"))
			var rec setupRec
			if v == nil || json.Unmarshal(v, &rec) != nil || rec.Hash != c.codeHash ||
				!a.cfg.Now().Before(rec.Expires) || tx.Bucket(bCreds).Stats().KeyN > 0 {
				return errors.New("setup code no longer valid")
			}
			if err := tx.Bucket(bSetup).Delete([]byte("code")); err != nil {
				return err
			}
		}
		return a.addCred(tx, cred)
	})
	if err != nil {
		a.log.Info("passkey: registration refused", "err", err)
		fail(w, http.StatusForbidden, "registration refused")
		return
	}
	a.log.Warn("passkey: credential enrolled", "kind", c.kind)
	if c.kind == "setup" { // the owner just proved possession: sign in
		if err := a.newSession(w, r); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, map[string]string{"next": c.returnTo})
}

// SetupLink is the link the log offers next to the setup code: the
// /sessions page with the code in the fragment, which browsers never send
// to a server, proxy or access log (design §3.5, flow A).
func SetupLink(origin, code string) string {
	return strings.TrimRight(origin, "/") + "/sessions#code=" + code
}

// printSetupLink writes the setup link and a terminal QR of it to CodeOut,
// after the plain code line. The QR is drawn for a dark log viewer; the
// plain link works where it does not render.
func (a *Authenticator) printSetupLink(code string) {
	link := SetupLink(a.cfg.Origin, code)
	fmt.Fprintf(a.cfg.CodeOut, "passkey: or open %s\n", link)
	q, err := termqr.Render(link)
	if err != nil {
		a.log.Warn("passkey: setup QR not drawn", "err", err)
		return
	}
	fmt.Fprintf(a.cfg.CodeOut, "passkey: or scan this QR with your phone (same link):\n%s", q)
}
