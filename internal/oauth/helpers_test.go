package oauth

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/session"
)

const testRedirect = "https://claude.ai/api/mcp/auth_callback"

// fakeOwner is the test-only OwnerAuthenticator: POST /login/finish with
// ok=1 signs in.
type fakeOwner struct{ mgr *session.Manager }

func (f fakeOwner) Begin(w http.ResponseWriter, r *http.Request, returnTo string) {
	w.WriteHeader(http.StatusUnauthorized)
	io.WriteString(w, "login required:"+returnTo)
}
func (f fakeOwner) Finish(w http.ResponseWriter, r *http.Request) (string, error) {
	if r.FormValue("ok") != "1" {
		return "", errors.New("denied")
	}
	f.mgr.Issue(w)
	return r.FormValue("return"), nil
}
func (f fakeOwner) SignedIn(r *http.Request) (session.Session, bool) { return f.mgr.Get(r) }

type env struct {
	t        *testing.T
	srv      *Server
	as       *httptest.Server
	cimd     *httptest.Server
	cimdHits atomic.Int32
	clientID string
	offset   atomic.Int64 // seconds added to the clock
	cl       *http.Client
	store    Store
	verifier string
	cimdDoc  func(clientID string) map[string]any
}

func (e *env) now() time.Time          { return time.Now().Add(time.Duration(e.offset.Load()) * time.Second) }
func (e *env) advance(d time.Duration) { e.offset.Add(int64(d / time.Second)) }

func newEnv(t *testing.T, store Store) *env { t.Helper(); return newEnvScopes(t, store, nil) }

// newEnvScopes is newEnv with Config.Scopes (nil = DefaultScopes).
func newEnvScopes(t *testing.T, store Store, scopes []string) *env {
	t.Helper()
	e := &env{t: t, store: store, verifier: strings.Repeat("v", 43)}
	e.cimdDoc = func(id string) map[string]any {
		return map[string]any{"client_id": id, "client_name": "Test Client",
			"redirect_uris": []string{testRedirect, "http://localhost/callback"}, "token_endpoint_auth_method": "none"}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/client.json", func(w http.ResponseWriter, r *http.Request) {
		e.cimdHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(e.cimdDoc(e.clientID))
	})
	mux.HandleFunc("/redirect.json", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/client.json", http.StatusFound)
	})
	mux.HandleFunc("/valid-big.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		d := e.cimdDoc(e.cimd.URL + "/valid-big.json")
		d["padding"] = strings.Repeat("a", 70<<10)
		json.NewEncoder(w).Encode(d)
	})
	mux.HandleFunc("/pinned.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		d := e.cimdDoc(e.cimd.URL + "/pinned.json")
		d["redirect_uris"] = []string{"https://evil.example/cb", testRedirect}
		json.NewEncoder(w).Encode(d)
	})
	mux.HandleFunc("/big.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"client_name":"`+strings.Repeat("a", 70<<10)+`"}`)
	})
	e.cimd = httptest.NewTLSServer(mux)
	t.Cleanup(e.cimd.Close)
	e.clientID = e.cimd.URL + "/client.json"
	pool := x509.NewCertPool()
	pool.AddCert(e.cimd.Certificate())

	e.as = httptest.NewUnstartedServer(nil)
	e.as.StartTLS()
	t.Cleanup(e.as.Close)
	mgr, err := session.NewManager([]byte(strings.Repeat("k", 32)), 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	mgr.Now = e.now
	mgr.SetStore(session.NewMemStore())
	var clients []AllowedClient
	for _, p := range []string{"/client.json", "/redirect.json", "/big.json", "/valid-big.json", "/pinned.json"} {
		clients = append(clients, AllowedClient{ID: e.cimd.URL + p})
	}
	clients[4].RedirectURIs = []string{testRedirect}
	e.srv, err = New(Config{
		Issuer: e.as.URL, Resource: e.as.URL + "/mcp", Store: store, Scopes: scopes,
		Owner: fakeOwner{mgr}, Sessions: mgr, Now: e.now,
		CIMD: CIMDConfig{Clients: clients, RootCAs: pool,
			IPAllowed: func(a netip.Addr) bool { return a.IsLoopback() }},
		RateLimit: 1000, Burst: 1000, TokenRateLimit: 100000, TokenBurst: 100000,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.as.Config.Handler = e.srv.Handler()
	jar, _ := cookiejar.New(nil)
	e.cl = e.as.Client()
	e.cl.Jar = jar
	e.cl.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return e
}

func (e *env) challenge() string {
	h := sha256.Sum256([]byte(e.verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func (e *env) authParams(mods map[string]string) url.Values {
	v := url.Values{
		"response_type": {"code"}, "client_id": {e.clientID}, "redirect_uri": {testRedirect},
		"code_challenge": {e.challenge()}, "code_challenge_method": {"S256"},
		"resource": {e.as.URL + "/mcp"}, "state": {"st4te"}, "scope": {"truenas:read offline_access"},
	}
	for k, val := range mods {
		if val == "" {
			v.Del(k)
		} else {
			v.Set(k, val)
		}
	}
	return v
}

func (e *env) get(path string) *http.Response {
	e.t.Helper()
	r, err := e.cl.Get(e.as.URL + path)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func body(r *http.Response) string {
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return string(b)
}

func (e *env) login() {
	e.t.Helper()
	r, err := e.cl.PostForm(e.as.URL+"/login/finish", url.Values{"ok": {"1"}, "return": {"/x"}})
	if err != nil || r.StatusCode != http.StatusSeeOther {
		e.t.Fatalf("login: %v %v", err, r)
	}
	r.Body.Close()
}

var inputRE = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)

// consent GETs /authorize and returns the consent form's fields.
func (e *env) consent(params url.Values) (url.Values, string) {
	e.t.Helper()
	r := e.get("/authorize?" + params.Encode())
	b := body(r)
	if r.StatusCode != 200 {
		e.t.Fatalf("authorize status %d: %s", r.StatusCode, b)
	}
	f := url.Values{}
	for _, m := range inputRE.FindAllStringSubmatch(b, -1) {
		f.Set(m[1], html.UnescapeString(m[2]))
	}
	return f, b
}

// approve posts the consent form and returns the redirect Location.
func (e *env) approve(f url.Values, decision string) *url.URL {
	e.t.Helper()
	f = cloneValues(f)
	f.Set("decision", decision)
	r, err := e.cl.PostForm(e.as.URL+"/consent", f)
	if err != nil {
		e.t.Fatal(err)
	}
	b := body(r)
	if r.StatusCode != http.StatusFound {
		e.t.Fatalf("consent status %d: %s", r.StatusCode, b)
	}
	u, err := url.Parse(r.Header.Get("Location"))
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

func cloneValues(v url.Values) url.Values {
	o := url.Values{}
	for k, vs := range v {
		o[k] = append([]string(nil), vs...)
	}
	return o
}

func (e *env) getCode(mods map[string]string) string {
	e.t.Helper()
	e.login()
	f, _ := e.consent(e.authParams(mods))
	u := e.approve(f, "approve")
	code := u.Query().Get("code")
	if code == "" {
		e.t.Fatalf("no code in %s", u)
	}
	return code
}

func (e *env) token(form url.Values) (int, map[string]any) {
	e.t.Helper()
	r, err := e.cl.Post(e.as.URL+"/token", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		e.t.Fatal(err)
	}
	var out map[string]any
	json.Unmarshal([]byte(body(r)), &out)
	return r.StatusCode, out
}

func (e *env) exchange(code string, mods map[string]string) (int, map[string]any) {
	f := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {testRedirect},
		"client_id": {e.clientID}, "code_verifier": {e.verifier}}
	for k, v := range mods {
		f.Set(k, v)
	}
	return e.token(f)
}

func (e *env) refresh(rt string) (int, map[string]any) {
	return e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {e.clientID}})
}

func stores(t *testing.T) map[string]func() Store {
	return map[string]func() Store{
		"mem": func() Store { return NewMemStore() },
		"bolt": func() Store {
			s, err := OpenBoltStore(filepath.Join(t.TempDir(), "oauth.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			return s
		},
	}
}

var _ = context.Background

func jsonBody(t *testing.T, r *http.Response, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(body(r)), v); err != nil {
		t.Fatal(err)
	}
}

func anyStrings(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}

func mustMgr() *session.Manager {
	m, err := session.NewManager([]byte(strings.Repeat("k", 32)), time.Minute)
	if err != nil {
		panic(err)
	}
	m.SetStore(session.NewMemStore())
	return m
}
