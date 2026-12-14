package web

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAssetHandler(t *testing.T) {
	h := AssetHandler()
	for p, ct := range map[string]string{
		"/assets/app.css":       "text/css; charset=utf-8",
		"/assets/icons.svg":     "image/svg+xml",
		"/assets/logo-mark.svg": "image/svg+xml",
		"/favicon.svg":          "image/svg+xml",
		"/favicon.ico":          "image/x-icon",
		"/apple-touch-icon.png": "image/png",
		"/assets/icon-256.png":  "image/png",
		"/assets/icon-512.png":  "image/png",
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", p+"?v="+assets[p].hash, nil))
		if w.Code != 200 || w.Header().Get("Content-Type") != ct || w.Header().Get("X-Content-Type-Options") != "nosniff" ||
			!strings.Contains(w.Header().Get("Cache-Control"), "max-age=31536000") || w.Body.Len() == 0 {
			t.Errorf("%s: %d %v", p, w.Code, w.Header())
		}
		r := httptest.NewRequest("GET", p, nil)
		r.Header.Set("If-None-Match", w.Header().Get("ETag"))
		w2 := httptest.NewRecorder()
		h.ServeHTTP(w2, r)
		if w2.Code != http.StatusNotModified {
			t.Errorf("%s: conditional GET %d", p, w2.Code)
		}
	}
	for _, p := range []string{"/assets/", "/assets/../go.mod", "/assets/nope.css"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		if w.Code != 404 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	if u := AssetURL("app.css"); !strings.HasPrefix(u, "/assets/app.css?v=") || len(u) != len("/assets/app.css?v=")+8 {
		t.Errorf("asset URL %q", u)
	}
}

type sess struct {
	ID, ClientOrigin, Scope, LastIP string
	Created, LastUsed               time.Time
}

type pk struct {
	ID, ShortID       string
	Created, LastUsed time.Time
	Backup            bool
}

// Every page renders in the shared layout, escapes data, and has no inline
// style or script.
func TestPagesRender(t *testing.T) {
	site := &Site{Version: "1.2.3", Host: "mcp.example.net", NAS: func() bool { return false }}
	evil := `<b onmouseover="x">`
	cases := []struct {
		page   string
		data   any
		script bool
		want   []string
	}{
		{"login", map[string]string{"Mode": "setup", "ReturnTo": "/sessions"}, true, []string{"Set up your passkey", "Create passkey", `id="code"`, `id="aside-next" aria-labelledby="nh" hidden`}},
		{"login", map[string]string{"Mode": "login", "ReturnTo": evil}, true, []string{"Sign in with a passkey", "&lt;b onmouseover"}},
		{"login", map[string]string{"Mode": "add", "CSRF": "tok"}, true, []string{"Add a passkey", "This device", "Phone / security key", `data-csrf="tok"`}},
		{"error", evil, false, []string{"Authorization error", "&lt;b onmouseover"}},
		{"consent", map[string]any{"Origin": "claude.ai", "Issuer": "https://mcp.example.net", "CSRF": "c",
			"Scopes": []struct{ Name, Text string }{{"truenas:read", "Read TrueNAS alerts and app updates"}},
			"Fields": map[string]string{"state": evil}}, false,
			[]string{"Authorize access", `<button class="btn btn-primary" name="decision" value="approve">`, `<input type="hidden" name="state" value="&lt;b onmouseover=&#34;x&#34;&gt;">`}},
		{"sessions", map[string]any{"CSRF": "c", "Msg": "Revoked.", "Items": []sess{{ID: "f1", ClientOrigin: "https://claude.ai", Scope: "truenas:read truenas:apps:update"}},
			"Passkeys": []pk{{ID: "p1", ShortID: "p1", Backup: true}}}, false,
			[]string{"Connected apps", "Revoke all", "Synced", "Sign out everywhere", "Add another passkey", "Not connected", "Disabled", `title="truenas:apps:update">Update apps`}},
	}
	for _, c := range cases {
		var b bytes.Buffer
		if err := site.Render(&b, c.page, c.data, c.script); err != nil {
			t.Fatalf("%s: %v", c.page, err)
		}
		p := b.String()
		for _, w := range append(c.want, "truenas-remote-mcp 1.2.3", "Unofficial · not affiliated with iXsystems", `<svg class="vh" aria-hidden="true"`) {
			if !strings.Contains(p, w) {
				t.Errorf("%s lacks %q", c.page, w)
			}
		}
		for _, bad := range []string{" style=", "<style", "<script>", `onmouseover="`} {
			if strings.Contains(p, bad) {
				t.Errorf("%s has %q", c.page, bad)
			}
		}
		if strings.Contains(p, "/login/passkey.js") != c.script {
			t.Errorf("%s: script present %v", c.page, !c.script)
		}
	}
	// A nil Site still renders.
	var s *Site
	if err := s.Render(&bytes.Buffer{}, "error", "x", false); err != nil {
		t.Fatal(err)
	}
}

func TestAssetCacheNeedsCurrentHash(t *testing.T) {
	for _, q := range []string{"", "?v=deadbeef", "?v="} {
		w := httptest.NewRecorder()
		AssetHandler().ServeHTTP(w, httptest.NewRequest("GET", "/assets/app.css"+q, nil))
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-cache" {
			t.Errorf("%q: %d %q", q, w.Code, w.Header().Get("Cache-Control"))
		}
	}
}

func TestInitialIsFirstRuneUpper(t *testing.T) {
	var b bytes.Buffer
	data := map[string]any{"CSRF": "c", "Items": []sess{{ID: "f", ClientOrigin: "https://éclair.example", Scope: "truenas:read"}}}
	if err := (&Site{}).Render(&b, "sessions", data, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `<span class="avatar" aria-hidden="true">É</span>`) {
		t.Fatal("initial is not the upper-cased first rune")
	}
}
