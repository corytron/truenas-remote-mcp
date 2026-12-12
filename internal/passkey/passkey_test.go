package passkey_test

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/corytron/truenas-remote-mcp/internal/oauth"
	"github.com/corytron/truenas-remote-mcp/internal/passkey"
	"github.com/corytron/truenas-remote-mcp/internal/passkey/passkeytest"
	"github.com/corytron/truenas-remote-mcp/internal/session"
)

const (
	rpID   = "mcp.example.net"
	origin = "https://mcp.example.net"
)

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

type env struct {
	t     *testing.T
	pk    *passkey.Authenticator
	store *oauth.BoltStore
	sess  *session.Manager
	srv   *httptest.Server
	logs  *lockedBuf
	codes *lockedBuf
	off   time.Duration
	mu    sync.Mutex
}

func (e *env) now() time.Time { e.mu.Lock(); defer e.mu.Unlock(); return time.Now().Add(e.off) }
func (e *env) advance(d time.Duration) {
	e.mu.Lock()
	e.off += d
	e.mu.Unlock()
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, logs: &lockedBuf{}, codes: &lockedBuf{}}
	log := slog.New(slog.NewTextHandler(e.logs, nil))
	st, err := oauth.OpenBoltStore(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e.store = st
	e.sess, _ = session.NewManager(bytes.Repeat([]byte("k"), 32), time.Hour)
	e.sess.Now = e.now
	ss, err := session.NewBoltStore(st.DB())
	if err != nil {
		t.Fatal(err)
	}
	e.sess.SetStore(ss)
	e.pk, err = passkey.New(passkey.Config{RPID: rpID, Origin: origin, Sessions: e.sess, Log: log, Now: e.now, CodeOut: e.codes,
		ClientIP: func(r *http.Request) string { return r.Header.Get("X-Test-IP") }}, st.DB())
	if err != nil {
		t.Fatal(err)
	}
	as, err := oauth.New(oauth.Config{
		Issuer: origin, Resource: origin + "/mcp", Store: st, Owner: e.pk, Sessions: e.sess,
		RateLimit: 1000, Burst: 1000, Now: e.now, Log: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.srv = httptest.NewTLSServer(as.Handler())
	t.Cleanup(e.srv.Close)
	return e
}

// setupCode extracts the code the server logged at startup.
func (e *env) setupCode() string {
	if strings.Contains(e.logs.String(), "-") && regexp.MustCompile(`[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}`).MatchString(e.logs.String()) {
		e.t.Fatal("setup code leaked into the structured log")
	}
	ms := regexp.MustCompile(`: ([A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4})\n`).FindAllStringSubmatch(e.codes.String(), -1)
	if ms == nil {
		e.t.Fatalf("no setup code on stderr output: %s", e.codes.String())
	}
	m := ms[len(ms)-1]
	return m[1]
}

// browser is one cookie-jar client.
type browser struct {
	e   *env
	c   *http.Client
	va  *passkeytest.Authenticator
	ip  string
	cid string // last ceremony id, sent automatically as X-Ceremony
}

func (e *env) browser() *browser {
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Transport: e.srv.Client().Transport, Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &browser{e: e, c: c}
}

func (b *browser) do(method, path, ctype, body string, hdr ...string) (int, string) {
	b.e.t.Helper()
	req, _ := http.NewRequest(method, b.e.srv.URL+path, strings.NewReader(body))
	req.Header.Set("X-Test-IP", b.ip)
	if b.cid != "" {
		req.Header.Set(passkey.CeremonyHeader, b.cid)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := b.c.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer res.Body.Close()
	if c := res.Header.Get(passkey.CeremonyHeader); c != "" {
		b.cid = c
	}
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(out)
}

func (b *browser) postJSON(path, body string, hdr ...string) (int, string) {
	return b.do("POST", path, "application/json", body, hdr...)
}

// enrol registers the first passkey with code; returns the HTTP status of the
// finish step (or of the options step when that is refused).
func (b *browser) enrol(code string) int {
	b.e.t.Helper()
	if b.va == nil {
		b.va = passkeytest.New(b.e.t, rpID, origin)
	}
	st, opts := b.postJSON("/login/register/options", `{"code":"`+code+`","returnTo":"/sessions"}`)
	if st != 200 {
		return st
	}
	st, _ = b.postJSON("/login/register/finish", string(b.va.Create(b.e.t, []byte(opts))))
	return st
}

func (b *browser) options() string {
	b.e.t.Helper()
	st, opts := b.postJSON("/login/options", `{"returnTo":"/sessions"}`)
	if st != 200 {
		b.e.t.Fatalf("login options: %d %s", st, opts)
	}
	return opts
}

func (b *browser) signedIn() bool {
	st, _ := b.do("GET", "/sessions", "", "")
	return st == 200
}

func enrolled(t *testing.T) (*env, *browser) {
	e := newEnv(t)
	b := e.browser()
	if st := b.enrol(e.setupCode()); st != 200 {
		t.Fatalf("enrol: %d", st)
	}
	if !b.signedIn() {
		t.Fatal("setup should sign the owner in")
	}
	return e, b
}

// login signs a fresh browser in with va and returns the finish status.
func (e *env) login(va *passkeytest.Authenticator) (*browser, int) {
	b := e.browser()
	b.va = va
	opts := b.options()
	st, _ := b.postJSON("/login/finish", string(va.Assert(e.t, []byte(opts))))
	return b, st
}

func TestEnrolThenLogin(t *testing.T) {
	e, owner := enrolled(t)
	// Unauthenticated browsers cannot see /sessions; the page offers sign-in.
	anon := e.browser()
	if st, body := anon.do("GET", "/sessions", "", ""); st != 401 || !strings.Contains(body, "Sign in with a passkey") {
		t.Fatalf("anon /sessions: %d %q", st, body)
	}
	b, st := e.login(owner.va)
	if st != http.StatusSeeOther || !b.signedIn() {
		t.Fatalf("login: %d signedIn=%v", st, b.signedIn())
	}
}

func TestSetupCodeRules(t *testing.T) {
	t.Run("hashed at rest, wrong code refused", func(t *testing.T) {
		e := newEnv(t)
		if st := e.browser().enrol("AAAA-AAAA-AAAA-AAAA"); st != 403 {
			t.Fatalf("wrong code: %d", st)
		}
		if st := e.browser().enrol(e.setupCode()); st != 200 {
			t.Fatalf("right code after a wrong one: %d", st)
		}
	})
	t.Run("expires after 15 minutes", func(t *testing.T) {
		e := newEnv(t)
		code := e.setupCode()
		e.advance(15*time.Minute + time.Second)
		if st := e.browser().enrol(code); st != 403 {
			t.Fatalf("expired code: %d", st)
		}
	})
	t.Run("reuse refused and enrolment closed", func(t *testing.T) {
		e, _ := enrolled(t)
		code := e.setupCode()
		if st := e.browser().enrol(code); st != 403 {
			t.Fatalf("reused code: %d", st)
		}
		if _, err := e.pk.IssueSetupCode(); err == nil {
			t.Fatal("a new code was issued although a credential exists")
		}
	})
	t.Run("two ceremonies, one winner", func(t *testing.T) {
		e := newEnv(t)
		code := e.setupCode()
		a, b := e.browser(), e.browser()
		a.va, b.va = passkeytest.New(t, rpID, origin), passkeytest.New(t, rpID, origin)
		_, oa := a.postJSON("/login/register/options", `{"code":"`+code+`"}`)
		_, ob := b.postJSON("/login/register/options", `{"code":"`+code+`"}`)
		if st, _ := a.postJSON("/login/register/finish", string(a.va.Create(t, []byte(oa)))); st != 200 {
			t.Fatalf("first: %d", st)
		}
		if st, _ := b.postJSON("/login/register/finish", string(b.va.Create(t, []byte(ob)))); st != 403 {
			t.Fatalf("second: %d", st)
		}
	})
	t.Run("wrong guesses do not burn the code", func(t *testing.T) {
		e := newEnv(t)
		code := e.setupCode()
		for i := 0; i < 20; i++ {
			e.browser().enrol("BBBB-BBBB-BBBB-BBBB")
		}
		if st := e.browser().enrol(code); st != 200 {
			t.Fatalf("code should still be valid: %d", st)
		}
	})
	t.Run("code not stored in clear", func(t *testing.T) {
		e := newEnv(t)
		code := e.setupCode()
		var raw []byte
		raw, _ = io.ReadAll(mustSnapshot(t, e))
		if bytes.Contains(raw, []byte(code)) || bytes.Contains(raw, []byte(strings.ReplaceAll(code, "-", ""))) {
			t.Fatal("setup code found in the database file")
		}
	})
}

func mustSnapshot(t *testing.T, e *env) io.Reader {
	var buf bytes.Buffer
	if err := e.store.DB().View(func(tx *bolt.Tx) error { _, err := tx.WriteTo(&buf); return err }); err != nil {
		t.Fatal(err)
	}
	return &buf
}

func TestLoginCSRFChallengeBinding(t *testing.T) {
	e, owner := enrolled(t)
	victim := e.browser()
	victim.va = owner.va
	victimOpts := victim.options()
	// The attacker has their own pre-auth cookie and tries to complete the
	// victim's challenge (or any assertion) under it.
	attacker := e.browser()
	attacker.va = owner.va
	attacker.options()
	body := string(owner.va.Assert(t, []byte(victimOpts)))
	if st, _ := attacker.postJSON("/login/finish", body); st != 401 || attacker.signedIn() {
		t.Fatalf("challenge from another cookie accepted: %d", st)
	}
	// No cookie at all.
	if st, _ := e.browser().postJSON("/login/finish", body); st != 401 {
		t.Fatalf("no cookie: %d", st)
	}
	// The victim's own ceremony was not disturbed.
	if st, _ := victim.postJSON("/login/finish", body); st != 303 || !victim.signedIn() {
		t.Fatalf("victim's own finish: %d", st)
	}
}

func TestReplayedFinishRefused(t *testing.T) {
	e, owner := enrolled(t)
	b := e.browser()
	b.va = owner.va
	opts := b.options()
	body := string(owner.va.Assert(t, []byte(opts)))
	if st, _ := b.postJSON("/login/finish", body); st != 303 {
		t.Fatalf("first finish: %d", st)
	}
	// Same cookie jar (the server cleared the cookie; re-add via a new
	// options call would give a new challenge, so the old body cannot match).
	b2 := e.browser()
	b2.options()
	if st, _ := b2.postJSON("/login/finish", body); st != 401 {
		t.Fatalf("replay with a fresh challenge: %d", st)
	}
	if st, _ := b.postJSON("/login/finish", body); st != 401 {
		t.Fatalf("replay on the used cookie: %d", st)
	}
}

func TestChallengeExpires(t *testing.T) {
	e, owner := enrolled(t)
	b := e.browser()
	b.va = owner.va
	opts := b.options()
	e.advance(2*time.Minute + time.Second)
	if st, _ := b.postJSON("/login/finish", string(owner.va.Assert(t, []byte(opts)))); st != 401 {
		t.Fatalf("expired challenge: %d", st)
	}
}

func TestSignCountRegressionRefused(t *testing.T) {
	e, owner := enrolled(t)
	owner.va.Counter = 10
	if _, st := e.login(owner.va); st != 303 {
		t.Fatalf("counter 11: %d", st)
	}
	owner.va.Counter = 4 // Assert increments to 5, below the stored 11
	b, st := e.login(owner.va)
	if st != 401 || b.signedIn() {
		t.Fatalf("regressed counter accepted: %d", st)
	}
	if !strings.Contains(e.logs.String(), "sign count regression") {
		t.Fatal("regression not logged")
	}
	owner.va.Counter = 11 // equal is a regression too (Assert makes it 12: fine)
	if _, st := e.login(owner.va); st != 303 {
		t.Fatalf("a later counter should work: %d", st)
	}
}

func TestUserVerificationRequired(t *testing.T) {
	e, owner := enrolled(t)
	owner.va.UserVerified = false
	if b, st := e.login(owner.va); st != 401 || b.signedIn() {
		t.Fatalf("assertion without UV accepted: %d", st)
	}
	// Registration without UV is refused as well.
	e2 := newEnv(t)
	b := e2.browser()
	b.va = passkeytest.New(t, rpID, origin)
	b.va.UserVerified = false
	if st := b.enrol(e2.setupCode()); st == 200 {
		t.Fatal("registration without UV accepted")
	}
}

func TestLoginRequiresJSON(t *testing.T) {
	e, _ := enrolled(t)
	b := e.browser()
	if st, _ := b.do("POST", "/login/options", "application/x-www-form-urlencoded", "returnTo=/x"); st != 400 {
		t.Fatalf("form-encoded options: %d", st)
	}
}

func addCSRF(t *testing.T, b *browser) string {
	_, page := b.do("GET", "/login/add", "", "")
	m := regexp.MustCompile(`data-csrf="([^"]+)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("add page lacks a CSRF token: %s", page)
	}
	return m[1]
}

// reauth performs the fresh passkey assertion that adding a passkey needs.
func reauth(t *testing.T, b *browser, csrf string) int {
	st, opts := b.postJSON("/login/reauth/options", `{}`, "X-CSRF-Token", csrf)
	if st != 200 {
		return st
	}
	st, _ = b.postJSON("/login/reauth/finish", string(b.va.Assert(t, []byte(opts))), "X-CSRF-Token", csrf)
	return st
}

func TestAddSecondPasskey(t *testing.T) {
	e, owner := enrolled(t)
	csrf := addCSRF(t, owner)
	if st, _ := owner.postJSON("/login/add/options", `{}`); st != 403 {
		t.Fatalf("add without CSRF: %d", st)
	}
	if st, _ := e.browser().postJSON("/login/add/options", `{}`, "X-CSRF-Token", csrf); st != 403 {
		t.Fatalf("add while signed out: %d", st)
	}
	second := passkeytest.New(t, rpID, origin)
	st, opts := owner.postJSON("/login/add/options", `{}`, "X-CSRF-Token", csrf)
	if st != 200 {
		t.Fatalf("add options: %d %s", st, opts)
	}
	if st, _ := owner.postJSON("/login/register/finish", string(second.Create(t, []byte(opts)))); st != 403 {
		t.Fatalf("finish without CSRF header: %d", st) // ceremony is consumed
	}
	_, opts = owner.postJSON("/login/add/options", `{}`, "X-CSRF-Token", csrf)
	st, _ = owner.postJSON("/login/register/finish", string(second.Create(t, []byte(opts))), "X-CSRF-Token", csrf)
	if st != 200 {
		t.Fatalf("add finish: %d", st)
	}
	if _, st := e.login(second); st != 303 {
		t.Fatalf("second passkey cannot sign in: %d", st)
	}
	if _, st := e.login(owner.va); st != 303 {
		t.Fatalf("first passkey stopped working: %d", st)
	}
	// Registering an existing credential ID is refused, not overwritten.
	_, opts = owner.postJSON("/login/add/options", `{}`, "X-CSRF-Token", csrf)
	if st, _ := owner.postJSON("/login/register/finish", string(second.Create(t, []byte(opts))), "X-CSRF-Token", csrf); st != 403 {
		t.Fatalf("duplicate credential ID: %d", st)
	}
}

func TestAddNeedsFreshAssertion(t *testing.T) {
	e, owner := enrolled(t)
	csrf := addCSRF(t, owner)
	e.advance(3 * time.Minute) // the session is still valid, the assertion is stale
	if st, _ := owner.postJSON("/login/add/options", `{}`, "X-CSRF-Token", csrf); st != 403 {
		t.Fatalf("stale session added a passkey: %d", st)
	}
	if st := reauth(t, owner, csrf); st != 200 {
		t.Fatalf("reauth: %d", st)
	}
	st, opts := owner.postJSON("/login/add/options", `{}`, "X-CSRF-Token", csrf)
	if st != 200 {
		t.Fatalf("add after reauth: %d", st)
	}
	// An assertion by a wrong key does not count as step-up.
	e.advance(3 * time.Minute)
	imposter := &browser{e: e, c: owner.c, va: passkeytest.New(t, rpID, origin)}
	imposter.va.UserHandle = owner.va.UserHandle
	if st := reauth(t, imposter, csrf); st == 200 {
		t.Fatal("unknown credential passed step-up")
	}
	_ = opts
}

func TestPasskeyListAndRemove(t *testing.T) {
	e, owner := enrolled(t)
	_, page := owner.do("GET", "/sessions", "", "")
	if !strings.Contains(page, "Passkeys") {
		t.Fatal("passkeys not listed")
	}
	idRe := regexp.MustCompile(`name="id" value="([A-Za-z0-9_-]{20,})"`)
	first := idRe.FindStringSubmatch(page)[1]
	csrf := csrfOf(t, owner)
	const fm = "application/x-www-form-urlencoded"
	rm := func(id, c string) (int, string) {
		return owner.do("POST", "/sessions/passkey/remove", fm, url.Values{"id": {id}, "csrf": {c}}.Encode())
	}
	if st, _ := rm(first, "bad"); st != 403 {
		t.Fatalf("remove without CSRF: %d", st)
	}
	if _, body := rm(first, csrf); !strings.Contains(body, "last passkey") {
		t.Fatalf("last passkey removable: %s", body)
	}
	// Add a second, then remove the first.
	acsrf := addCSRF(t, owner)
	second := passkeytest.New(t, rpID, origin)
	_, opts := owner.postJSON("/login/add/options", `{}`, "X-CSRF-Token", acsrf)
	if st, _ := owner.postJSON("/login/register/finish", string(second.Create(t, []byte(opts))), "X-CSRF-Token", acsrf); st != 200 {
		t.Fatal("add failed")
	}
	if _, body := rm(first, csrf); !strings.Contains(body, "Passkey removed") {
		t.Fatalf("remove: %s", body)
	}
	if _, st := e.login(owner.va); st == 303 {
		t.Fatal("removed passkey still signs in")
	}
	if _, st := e.login(second); st != 303 {
		t.Fatal("remaining passkey broke")
	}
	// Reset (CLI) wipes everything and a new setup code can be issued.
	if err := passkey.Reset(e.store.DB()); err != nil {
		t.Fatal(err)
	}
	if e.pk.HasCredential() {
		t.Fatal("reset left a passkey")
	}
	if _, err := e.pk.IssueSetupCode(); err != nil {
		t.Fatal(err)
	}
}

func TestSeveralTabs(t *testing.T) {
	e, owner := enrolled(t)
	b := e.browser()
	b.va = owner.va
	tab := func() (string, string) {
		st, o := b.postJSON("/login/options", `{}`)
		if st != 200 {
			t.Fatal(st)
		}
		return o, b.cid
	}
	o1, c1 := tab()
	o2, c2 := tab()
	if c1 == c2 {
		t.Fatal("ceremony ids collide")
	}
	if st, _ := b.postJSON("/login/finish", string(owner.va.Assert(t, []byte(o1))), passkey.CeremonyHeader, c1); st != 303 {
		t.Fatalf("tab 1 broken by tab 2: %d", st)
	}
	if st, _ := b.postJSON("/login/finish", string(owner.va.Assert(t, []byte(o2))), passkey.CeremonyHeader, c2); st != 303 {
		t.Fatalf("tab 2: %d", st)
	}
}

func TestStorelessManagerRefused(t *testing.T) {
	e := newEnv(t)
	bare, _ := session.NewManager(bytes.Repeat([]byte("k"), 32), time.Hour)
	if _, err := passkey.New(passkey.Config{RPID: rpID, Origin: origin, Sessions: bare}, e.store.DB()); err == nil {
		t.Fatal("passkey.New accepted a store-less session manager")
	}
	if _, err := oauth.New(oauth.Config{Issuer: origin, Resource: origin + "/mcp", Store: e.store, Owner: e.pk, Sessions: bare}); err == nil {
		t.Fatal("oauth.New accepted a store-less session manager")
	}
}

func TestOtherIPsCannotEvictPendingChallenge(t *testing.T) {
	e, owner := enrolled(t)
	victim := e.browser()
	victim.va, victim.ip = owner.va, "192.0.2.1"
	opts := victim.options()
	for i := 0; i < 100; i++ { // 100 other clients, 10 ceremonies each beyond the per-IP cap
		a := e.browser()
		a.ip = "198.51.100." + strconv.Itoa(i)
		for j := 0; j < 10; j++ {
			a.postJSON("/login/options", `{}`)
		}
	}
	if st, _ := victim.postJSON("/login/finish", string(owner.va.Assert(t, []byte(opts)))); st != 303 {
		t.Fatalf("victim's challenge was evicted: %d", st)
	}
}

func csrfOf(t *testing.T, b *browser) string {
	t.Helper()
	_, page := b.do("GET", "/sessions", "", "")
	m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no csrf in /sessions: %s", page)
	}
	return m[1]
}

func seedFamilies(t *testing.T, e *env, ids ...string) {
	for _, id := range ids {
		err := e.store.PutGrant("c-"+id, oauth.Family{ID: id, ClientOrigin: id + ".client.example", Scope: "truenas:read",
			Created: time.Now(), LastUsed: time.Now(), LastIP: "192.0.2.7"},
			oauth.RefreshRecord{Hash: "r-" + id, FamilyID: id},
			oauth.AccessRecord{Hash: "a-" + id, FamilyID: id, Expires: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func nFamilies(e *env) int { f, _ := e.store.ListFamilies(); return len(f) }

func TestSessionsPageAndCSRF(t *testing.T) {
	e, owner := enrolled(t)
	seedFamilies(t, e, "fam1", "fam2", "fam3")
	_, page := owner.do("GET", "/sessions", "", "")
	for _, want := range []string{"fam1.client.example", "192.0.2.7", "truenas:read", "Revoke all", "Sign out everywhere"} {
		if !strings.Contains(page, want) {
			t.Fatalf("page lacks %q", want)
		}
	}
	csrf := csrfOf(t, owner)
	form := func(kv ...string) string {
		v := url.Values{}
		for i := 0; i+1 < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return v.Encode()
	}
	const fm = "application/x-www-form-urlencoded"
	for _, path := range []string{"/sessions/revoke", "/sessions/revoke-all", "/sessions/signout", "/sessions/signout-all"} {
		if st, _ := owner.do("POST", path, fm, form("id", "fam1")); st != 403 {
			t.Fatalf("%s without CSRF: %d", path, st)
		}
		if st, _ := owner.do("POST", path, fm, form("id", "fam1", "csrf", "forged")); st != 403 {
			t.Fatalf("%s with a forged token: %d", path, st)
		}
		if st, _ := e.browser().do("POST", path, fm, form("id", "fam1", "csrf", csrf)); st != 401 {
			t.Fatalf("%s signed out: %d", path, st)
		}
	}
	if nFamilies(e) != 3 || !owner.signedIn() {
		t.Fatal("a refused request changed state")
	}
	if st, _ := owner.do("POST", "/sessions/revoke", fm, form("id", "fam1", "csrf", csrf)); st != 200 || nFamilies(e) != 2 {
		t.Fatalf("revoke one: %d, %d left", st, nFamilies(e))
	}
	if _, ok, _ := e.store.GetAccess("a-fam1"); ok {
		t.Fatal("revoked family's token survived")
	}
	if st, _ := owner.do("POST", "/sessions/revoke-all", fm, form("csrf", csrf)); st != 200 || nFamilies(e) != 0 {
		t.Fatalf("revoke all: %d, %d left", st, nFamilies(e))
	}
}

func TestSignOutAndEverywhere(t *testing.T) {
	e, a := enrolled(t)
	b, _ := e.login(a.va)
	c, _ := e.login(a.va)
	const fm = "application/x-www-form-urlencoded"
	// Keep a copy of b's cookie to prove the server rejects it after sign-out.
	u, _ := url.Parse(e.srv.URL)
	stolen := b.c.Jar.Cookies(u)
	if st, _ := b.do("POST", "/sessions/signout", fm, "csrf="+csrfOf(t, b)); st != http.StatusSeeOther {
		t.Fatalf("signout: %d", st)
	}
	replay := e.browser()
	replay.c.Jar.SetCookies(u, stolen)
	if replay.signedIn() || b.signedIn() {
		t.Fatal("signed-out session still valid server-side")
	}
	if !a.signedIn() || !c.signedIn() {
		t.Fatal("sign out ended other sessions")
	}
	if st, _ := a.do("POST", "/sessions/signout-all", fm, "csrf="+csrfOf(t, a)); st != http.StatusSeeOther {
		t.Fatalf("signout-all: %d", st)
	}
	if a.signedIn() || c.signedIn() {
		t.Fatal("sign out everywhere left a session alive")
	}
	if _, st := e.login(a.va); st != 303 {
		t.Fatalf("signing in again: %d", st)
	}
}
