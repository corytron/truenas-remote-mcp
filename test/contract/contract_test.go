//go:build contract

// Package contract runs design §8's Contract row against a real TrueNAS
// SCALE 25.10 (issue #8, open item O2): a restricted key may call alert.list,
// app.query and core.subscribe("alert.list") and is refused for the rest.
// With TRUENAS_CONTRACT_APPS_WRITE=1 (contract-setup -apps-write, D27) the
// key also holds APPS_WRITE, so the app write methods are not expected to be
// refused; everything outside apps still is.
// It skips unless the TRUENAS_CONTRACT_* variables are set.
package contract

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/corytron/truenas-remote-mcp/internal/truenas"
)

func env(t *testing.T) (url, user, key, fp string) {
	t.Helper()
	url, user, key, fp = os.Getenv("TRUENAS_CONTRACT_URL"), os.Getenv("TRUENAS_CONTRACT_USER"),
		os.Getenv("TRUENAS_CONTRACT_KEY"), os.Getenv("TRUENAS_CONTRACT_FINGERPRINT")
	if url == "" || user == "" || key == "" || fp == "" {
		t.Skip("TRUENAS_CONTRACT_{URL,USER,KEY,FINGERPRINT} not set")
	}
	return
}

// rawConn is a minimal JSON-RPC 2.0 connection, pinned to the fingerprint.
type rawConn struct {
	t      *testing.T
	c      *websocket.Conn
	id     int
	events []json.RawMessage // frames without an id (notifications)
}

type rpcErr struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

func dial(ctx context.Context, t *testing.T, url, fp string) *rawConn {
	t.Helper()
	pin, err := truenas.ParseFingerprint(fp)
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // leaf pinned below
		VerifyConnection: func(cs tls.ConnectionState) error {
			s := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if string(s[:]) != string(pin) {
				return errors.New("certificate fingerprint does not match the pin")
			}
			return nil
		},
	}}}
	c, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPClient: hc})
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadLimit(16 << 20)
	t.Cleanup(func() { c.CloseNow() })
	return &rawConn{t: t, c: c}
}

// call sends one request and returns the result or the RPC error.
func (r *rawConn) call(ctx context.Context, method string, params ...any) (json.RawMessage, *rpcErr) {
	r.id++
	if params == nil {
		params = []any{}
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": r.id, "method": method, "params": params})
	if err := r.c.Write(ctx, websocket.MessageText, b); err != nil {
		r.t.Fatal(err)
	}
	for {
		_, m, err := r.c.Read(ctx)
		if err != nil {
			r.t.Fatalf("%s: read: %v", method, err)
		}
		var f struct {
			ID     *int            `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *rpcErr         `json:"error"`
		}
		if json.Unmarshal(m, &f) != nil {
			continue
		}
		if f.ID == nil {
			r.events = append(r.events, m)
			continue
		}
		if *f.ID == r.id {
			return f.Result, f.Error
		}
	}
}

func login(ctx context.Context, t *testing.T) *rawConn {
	url, user, key, fp := env(t)
	r := dial(ctx, t, url, fp)
	res, e := r.call(ctx, "auth.login_ex", map[string]string{"mechanism": "API_KEY_PLAIN", "username": user, "api_key": key})
	if e != nil || !strings.Contains(string(res), "SUCCESS") {
		t.Fatalf("login: %s %+v", res, e)
	}
	return r
}

// TestAllowed proves the three allowed calls and logs their wire shapes.
func TestAllowed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := login(ctx, t)

	res, e := r.call(ctx, "alert.list")
	if e != nil {
		t.Fatalf("alert.list refused: %+v", e)
	}
	t.Logf("ALLOWED alert.list: %.1500s", res)
	var alerts []map[string]json.RawMessage
	if err := json.Unmarshal(res, &alerts); err != nil {
		t.Fatalf("alert.list shape: %v", err)
	}
	if len(alerts) > 0 {
		keys := make([]string, 0)
		for k := range alerts[0] {
			keys = append(keys, k)
		}
		t.Logf("alert.list fields: %v", keys)
	}

	res, e = r.call(ctx, "app.query")
	if e != nil {
		t.Fatalf("app.query refused: %+v", e)
	}
	t.Logf("ALLOWED app.query: %.1500s", res)

	res, e = r.call(ctx, "core.subscribe", "alert.list")
	if e != nil {
		t.Fatalf("core.subscribe refused: %+v", e)
	}
	t.Logf("ALLOWED core.subscribe(alert.list): %s", res)
	// Collect events for a few seconds (a quiet guest may send none).
	cctx, cc := context.WithTimeout(ctx, 5*time.Second)
	defer cc()
	for {
		_, m, err := r.c.Read(cctx)
		if err != nil {
			break
		}
		t.Logf("EVENT frame: %.1500s", m)
	}
	for _, m := range r.events {
		t.Logf("EVENT frame (during call): %.1500s", m)
	}
}

// TestRefused proves everything else is refused. system.reboot is a pure
// refusal check: if it is accepted the test stops at once.
func TestRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := login(ctx, t)

	if res, e := r.call(ctx, "system.reboot", "contract refusal check"); e == nil {
		t.Fatalf("system.reboot was ACCEPTED (%s): stop and investigate", res)
	} else {
		t.Logf("REFUSED system.reboot: code=%d message=%q data=%.300s", e.Code, e.Message, e.Data)
	}
	cases := []struct {
		method string
		params []any
	}{
		{"alert.dismiss", []any{"contract-nonexistent-uuid"}},
		{"alert.restore", []any{"contract-nonexistent-uuid"}},
		{"user.query", nil},
		{"pool.query", nil},
		{"filesystem.listdir", []any{"/"}},
		{"api_key.query", nil},
	}
	if os.Getenv("TRUENAS_CONTRACT_APPS_WRITE") != "1" {
		// APPS_READ only: the app write methods are refused too.
		cases = append(cases, []struct {
			method string
			params []any
		}{
			{"app.start", []any{"contract-nonexistent-app"}},
			{"app.stop", []any{"contract-nonexistent-app"}},
			{"app.upgrade", []any{"contract-nonexistent-app", map[string]any{}}},
			{"app.pull_images", []any{"contract-nonexistent-app", map[string]any{"redeploy": true}}},
		}...)
	}
	for _, c := range cases {
		res, e := r.call(ctx, c.method, c.params...)
		if e == nil {
			t.Errorf("%s was ALLOWED: %.300s", c.method, res)
			continue
		}
		t.Logf("REFUSED %s: code=%d message=%q data=%.300s", c.method, e.Code, e.Message, e.Data)
	}
}

// TestClient runs the real internal/truenas client with the restricted key.
func TestClient(t *testing.T) {
	url, user, key, fp := env(t)
	c, err := truenas.New(truenas.Config{URL: url, Username: user, APIKey: key, Fingerprint: fp})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	go c.Run(ctx)
	deadline := time.After(30 * time.Second)
	for {
		select {
		case ev := <-c.Events():
			if ev.Kind != truenas.EventResync {
				continue
			}
			alerts, _, st := c.Snapshot()
			if !st.Live() {
				t.Fatalf("not live after resync: %+v", st)
			}
			apps, err := c.Apps(ctx)
			if err != nil {
				t.Fatalf("Apps: %v", err)
			}
			t.Logf("client synced: %d alerts, %d apps", len(alerts), len(apps))
			for _, a := range alerts {
				t.Logf("alert %s level=%s klass=%s datetime=%s", a.Ident(), a.Level, a.Klass, a.Datetime)
			}
			return
		case <-deadline:
			t.Fatalf("no resync in 30 s: %+v", c.Status())
		}
	}
}
