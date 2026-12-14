//go:build upgrade

// Package upgrade is the upgrade test (design §7.1), run by
// tools/upgrade-test.sh: the released image writes real data through its
// HTTP endpoints, then this tree's build, run in the same container
// environment on the same /data, must keep it working.
//
// Networking: containers use the host network, so they reach the fake NAS
// on loopback and the test reaches them on loopback. The OAuth client's
// metadata document (CIMD) must be fetched from a public address over
// trusted TLS (design §3.2), so a throwaway Docker bridge with a
// public-range subnet gives the host an address the server accepts; the
// test serves the document there, under a test CA passed via SSL_CERT_FILE.
package upgrade

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/datafmt"
	"github.com/corytron/truenas-remote-mcp/internal/passkey"
	"github.com/corytron/truenas-remote-mcp/internal/passkey/passkeytest"
	"github.com/corytron/truenas-remote-mcp/test/fake"
)

const (
	publicURL  = "https://mcp.upgrade.test"
	rpID       = "mcp.upgrade.test"
	clientHost = "client.upgrade.test"
	subnet     = "11.231.0.0/24" // public range on purpose (see the package comment)
	gateway    = "11.231.0.1"
	redirect   = "http://localhost/callback"
	verifier   = "upgrade-test-verifier-0123456789abcdefghijklmnop"
)

func docker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// testCA writes a CA certificate to dir and returns a TLS certificate for
// clientHost signed by it.
func testCA(t *testing.T, dir string) tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "upgrade test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, ca, ca, &k.PublicKey, k)
	caCert, _ := x509.ParseCertificate(caDER)
	os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644)
	lk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: clientHost}, DNSNames: []string{clientHost},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, leaf, caCert, &lk.PublicKey, k)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: lk}
}

type env struct {
	t        *testing.T
	nas      *fake.Server
	dir      string // holds data/, ca.pem
	port     int
	clientID string
	name     string
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func newEnv(t *testing.T) *env {
	e := &env{t: t, dir: t.TempDir(), port: freePort(t), name: fmt.Sprintf("trmcp-upgrade-%d", time.Now().UnixNano())}
	os.Mkdir(filepath.Join(e.dir, "data"), 0o700)
	e.nas = fake.New(fake.Options{})
	t.Cleanup(e.nas.Close)
	e.nas.AddAlert("VolumeStatus", "WARNING", "seed alert")

	docker(t, "network", "create", "--subnet", subnet, "--gateway", gateway, e.name)
	t.Cleanup(func() { exec.Command("docker", "network", "rm", e.name).Run() })
	cert := testCA(t, e.dir)
	l, err := tls.Listen("tcp", gateway+":0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("listen on the bridge gateway: %v", err)
	}
	e.clientID = fmt.Sprintf("https://%s:%d/client.json", clientHost, l.Addr().(*net.TCPAddr).Port)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"client_id": e.clientID, "client_name": "Upgrade Test",
			"redirect_uris": []string{redirect}, "token_endpoint_auth_method": "none"})
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return e
}

// args is the docker run command line for image, or for the new binary run
// in that image's environment when bin is set.
func (e *env) args(image, bin string, detach bool) []string {
	a := []string{"run", "--name", e.name, "--network", "host", "--add-host", clientHost + ":" + gateway,
		"--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"-v", filepath.Join(e.dir, "data") + ":/data", "-v", filepath.Join(e.dir, "ca.pem") + ":/ca.pem:ro",
		"-e", "SSL_CERT_FILE=/ca.pem",
		"-e", "TRUENAS_MCP_LISTEN=127.0.0.1:" + strconv.Itoa(e.port),
		"-e", "TRUENAS_MCP_PUBLIC_URL=" + publicURL,
		"-e", "TRUENAS_MCP_NAS_URL=" + e.nas.URL(),
		"-e", "TRUENAS_MCP_NAS_USER=" + e.nas.Username(),
		"-e", "TRUENAS_MCP_NAS_API_KEY=" + e.nas.APIKey(),
		"-e", "TRUENAS_MCP_NAS_FINGERPRINT=" + e.nas.Fingerprint(),
		"-e", "TRUENAS_MCP_CLIENT_IDS=" + e.clientID,
		"-e", "TRUENAS_MCP_POLL_INTERVAL=1s"}
	if detach {
		a = append(a, "-d")
	} else {
		a = append(a, "--rm")
	}
	if bin != "" {
		a = append(a, "-v", bin+":/new:ro", "--entrypoint", "/new")
	}
	return append(a, image)
}

func (e *env) start(image, bin string) {
	e.t.Helper()
	docker(e.t, e.args(image, bin, true)...)
	e.t.Cleanup(func() { exec.Command("docker", "rm", "-f", e.name).Run() })
	for i := 0; i < 100; i++ {
		if r, err := http.Get(e.url("/healthz")); err == nil {
			r.Body.Close()
			if r.StatusCode == 200 {
				return
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	e.t.Fatalf("server did not come up:\n%s", e.logs())
}

func (e *env) logs() string {
	out, _ := exec.Command("docker", "logs", e.name).CombinedOutput()
	return string(out)
}

func (e *env) stop() {
	e.t.Helper()
	docker(e.t, "stop", "-t", "15", e.name)
	if e.t.Failed() || testing.Verbose() {
		e.t.Logf("server log:\n%s", e.logs())
	}
	docker(e.t, "rm", e.name)
}

func (e *env) url(p string) string { return "http://127.0.0.1:" + strconv.Itoa(e.port) + p }

// browser keeps cookies by name (the server's cookies are Secure and the
// test talks plain HTTP on loopback, so a standard jar would drop them).
type browser struct {
	e       *env
	cookies map[string]string
	cid     string
	va      *passkeytest.Authenticator
}

func (e *env) browser(va *passkeytest.Authenticator) *browser {
	return &browser{e: e, cookies: map[string]string{}, va: va}
}

func (b *browser) do(method, path, ctype, body string, hdr ...string) (*http.Response, string) {
	b.e.t.Helper()
	req, _ := http.NewRequest(method, b.e.url(path), strings.NewReader(body))
	req.Header.Set("Origin", publicURL)
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if b.cid != "" {
		req.Header.Set(passkey.CeremonyHeader, b.cid)
	}
	for k, v := range b.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	c := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer res.Body.Close()
	for _, ck := range res.Cookies() {
		if ck.MaxAge < 0 || ck.Value == "" {
			delete(b.cookies, ck.Name)
		} else {
			b.cookies[ck.Name] = ck.Value
		}
	}
	if c := res.Header.Get(passkey.CeremonyHeader); c != "" {
		b.cid = c
	}
	out, _ := io.ReadAll(res.Body)
	return res, string(out)
}

func (b *browser) postJSON(path, body string) (int, string) {
	r, s := b.do("POST", path, "application/json", body)
	return r.StatusCode, s
}

func (b *browser) signedIn() bool {
	r, _ := b.do("GET", "/sessions", "", "")
	return r.StatusCode == 200
}

func (b *browser) enrol(code string) {
	t := b.e.t
	st, opts := b.postJSON("/login/register/options", `{"code":"`+code+`","returnTo":"/sessions"}`)
	if st != 200 {
		t.Fatalf("register options: %d %s", st, opts)
	}
	if st, body := b.postJSON("/login/register/finish", string(b.va.Create(t, []byte(opts)))); st != 200 {
		t.Fatalf("register finish: %d %s", st, body)
	}
}

func (b *browser) login() {
	t := b.e.t
	st, opts := b.postJSON("/login/options", `{"returnTo":"/sessions"}`)
	if st != 200 {
		t.Fatalf("login options: %d %s", st, opts)
	}
	if st, body := b.postJSON("/login/finish", string(b.va.Assert(t, []byte(opts)))); st != 200 && st != 303 {
		t.Fatalf("login finish: %d %s", st, body)
	}
}

var inputRE = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)

// authorize runs /authorize and consent as the signed-in owner; returns the code.
func (b *browser) authorize() string {
	t := b.e.t
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"response_type": {"code"}, "client_id": {b.e.clientID}, "redirect_uri": {redirect},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
		"resource": {publicURL + "/mcp"}, "state": {"st4te"}, "scope": {"truenas:read offline_access"}}
	r, page := b.do("GET", "/authorize?"+q.Encode(), "", "")
	if r.StatusCode != 200 {
		t.Fatalf("authorize: %d %s", r.StatusCode, page)
	}
	f := url.Values{}
	for _, m := range inputRE.FindAllStringSubmatch(page, -1) {
		f.Set(m[1], html.UnescapeString(m[2]))
	}
	f.Set("decision", "approve")
	r, body := b.do("POST", "/consent", "application/x-www-form-urlencoded", f.Encode())
	loc, _ := url.Parse(r.Header.Get("Location"))
	if r.StatusCode != 302 || loc == nil || loc.Query().Get("code") == "" {
		t.Fatalf("consent: %d %s %s", r.StatusCode, r.Header.Get("Location"), body)
	}
	return loc.Query().Get("code")
}

func (e *env) token(form url.Values) map[string]any {
	e.t.Helper()
	r, err := http.PostForm(e.url("/token"), form)
	if err != nil {
		e.t.Fatal(err)
	}
	defer r.Body.Close()
	var out map[string]any
	json.NewDecoder(r.Body).Decode(&out)
	if r.StatusCode != 200 || out["access_token"] == nil || out["refresh_token"] == nil {
		e.t.Fatalf("token: %d %v", r.StatusCode, out)
	}
	return out
}

type changesOut struct {
	Cursor  string            `json:"cursor"`
	Reset   bool              `json:"reset"`
	Entries []json.RawMessage `json:"changes"`
}

// getChanges calls the get_changes tool with a bearer token.
func (e *env) getChanges(access, cursor string) changesOut {
	e.t.Helper()
	args := map[string]any{}
	if cursor != "" {
		args["cursor"] = cursor
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "get_changes", "arguments": args}})
	req, _ := http.NewRequest("POST", e.url("/mcp"), bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+access)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer r.Body.Close()
	raw, _ := io.ReadAll(r.Body)
	var rpc struct {
		Result struct {
			IsError           bool       `json:"isError"`
			StructuredContent changesOut `json:"structuredContent"`
		} `json:"result"`
	}
	if r.StatusCode != 200 || json.Unmarshal(raw, &rpc) != nil || rpc.Result.IsError || rpc.Result.StructuredContent.Cursor == "" {
		e.t.Fatalf("get_changes: %d %s", r.StatusCode, raw)
	}
	return rpc.Result.StructuredContent
}

// waitChanges polls get_changes(cursor) until it has at least n entries.
func (e *env) waitChanges(access, cursor string, n int) changesOut {
	e.t.Helper()
	var c changesOut
	for i := 0; i < 40; i++ {
		if c = e.getChanges(access, cursor); len(c.Entries) >= n || c.Reset {
			return c
		}
		time.Sleep(250 * time.Millisecond)
	}
	return c
}

var codeRE = regexp.MustCompile(`([A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4})`)

func TestUpgrade(t *testing.T) {
	oldImage, newBin := os.Getenv("UPGRADE_OLD_IMAGE"), os.Getenv("UPGRADE_NEW_BINARY")
	if oldImage == "" || newBin == "" {
		t.Skip("run through tools/upgrade-test.sh")
	}
	e := newEnv(t)
	va := passkeytest.New(t, rpID, publicURL)

	// 1. The released image: enrol, authorize, record changes.
	t.Logf("old: %s %s", os.Getenv("UPGRADE_OLD_TAG"), oldImage)
	e.start(oldImage, "")
	m := codeRE.FindStringSubmatch(e.logs())
	if m == nil {
		t.Fatalf("no setup code in the log:\n%s", e.logs())
	}
	b := e.browser(va)
	b.enrol(m[1])
	if !b.signedIn() {
		t.Fatal("enrolment did not sign the owner in")
	}
	tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {b.authorize()}, "redirect_uri": {redirect},
		"client_id": {e.clientID}, "code_verifier": {verifier}})
	access, refresh := tok["access_token"].(string), tok["refresh_token"].(string)
	base := e.waitChanges(access, "", 0)
	e.nas.AddAlert("ZpoolCapacity", "CRITICAL", "recorded by the old release")
	e.nas.AddAlert("SMART", "WARNING", "recorded by the old release")
	if c := e.waitChanges(access, base.Cursor, 2); c.Reset || len(c.Entries) < 2 {
		t.Fatalf("old release did not record changes: %+v nas %+v\n%s", c, e.nas.Stats(), e.logs())
	}
	e.stop()

	// What the released image left: a release from D28 on stamps its files,
	// and the new build re-stamps only when it migrates (datafmt.Open).
	wantApp := map[string]string{}
	for _, f := range []string{"oauth.db", "changes.db"} {
		wantApp[f] = "upgrade-test"
		if meta, ok, err := datafmt.Read(filepath.Join(e.dir, "data", f)); err == nil && ok && meta.Format == datafmt.Current {
			wantApp[f] = meta.App
		}
	}

	// 2. This tree's build on the same /data.
	e.start(oldImage, newBin)
	if !strings.Contains(e.logs(), `"msg":"data format"`) {
		t.Errorf("no data format line in the log:\n%s", e.logs())
	}
	if c := e.getChanges(access, base.Cursor); c.Reset || len(c.Entries) < 2 {
		t.Errorf("old access token / old cursor: reset %v, %d entries (want the old release's entries)", c.Reset, len(c.Entries))
	}
	tok2 := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {e.clientID}})
	e.getChanges(tok2["access_token"].(string), base.Cursor)
	b2 := e.browser(va)
	b2.login()
	if !b2.signedIn() {
		t.Error("the passkey enrolled by the old release no longer signs in")
	}
	e.stop()
	for _, f := range []string{"oauth.db", "changes.db"} {
		meta, ok, err := datafmt.Read(filepath.Join(e.dir, "data", f))
		if err != nil || !ok || meta.Format != datafmt.Current || meta.App != wantApp[f] {
			t.Errorf("%s stamp: %+v %v %v", f, meta, ok, err)
		}
	}

	// 3. Downgrade refusal, for each file: data from a newer format.
	for _, f := range []string{"oauth.db", "changes.db"} {
		db := filepath.Join(e.dir, "data", f)
		orig, _ := os.ReadFile(db)
		if err := datafmt.Stamp(db, datafmt.Meta{Format: datafmt.Current + 1, App: "v99.0.0"}); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(db)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		cmd := exec.CommandContext(ctx, "docker", e.args(oldImage, newBin, false)...)
		out, _ := cmd.CombinedOutput()
		cancel()
		want := fmt.Sprintf("data in /data was written by format %d (app v99.0.0); this build reads up to %d: use that version or newer",
			datafmt.Current+1, datafmt.Current)
		if code := cmd.ProcessState.ExitCode(); code != 1 || !strings.Contains(string(out), want) {
			t.Errorf("downgrade (%s): exit %d, want 1 with %q; output:\n%s", f, code, want, out)
		}
		if after, _ := os.ReadFile(db); !bytes.Equal(before, after) {
			t.Errorf("the refused start modified %s", f)
		}
		os.WriteFile(db, orig, 0o600) // back to the real stamp for the next file
	}
}
