// Command pageshots renders every owner page with fake data to static HTML,
// in a forced dark and light theme, for the visual-regression check
// (design §8). shots.sh screenshots the output and compares it with the
// approved mockup screenshots through gpu_toolkit.imgdiff.
//
//	go run ./tools/pageshots -out DIR
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/oauth"
	"github.com/corytron/truenas-remote-mcp/internal/web"
)

type page struct {
	name, tmpl string
	data       any
	script     bool
	edit       func(string) string // turns a rendered page into a JS-driven state
}

func main() {
	out := flag.String("out", "", "output directory")
	flag.Parse()
	if *out == "" {
		fmt.Fprintln(os.Stderr, "usage: pageshots -out DIR")
		os.Exit(2)
	}
	if err := run(*out); err != nil {
		fmt.Fprintln(os.Stderr, "pageshots:", err)
		os.Exit(1)
	}
}

func run(out string) error {
	site := &web.Site{Version: "1.0 beta 2", Host: "mcp.example.net", NAS: func() bool { return true }}
	at := func(s string) time.Time { t, _ := time.Parse("2006-01-02 15:04", s); return t }
	type scope struct{ Name, Text string }
	type opt struct{ Name, Text, Field, Icon, Help string }
	pages := []page{
		{"setup", "login", map[string]string{"Mode": "setup", "ReturnTo": "/sessions"}, true, nil},
		{"setup-prefilled", "login", map[string]string{"Mode": "setup", "ReturnTo": "/sessions"}, true, prefilled},
		{"signin", "login", map[string]string{"Mode": "login", "ReturnTo": "/sessions"}, true, nil},
		{"add-passkey", "login", map[string]string{"Mode": "add", "ReturnTo": "/sessions", "CSRF": "csrf"}, true, nil},
		{"authorize", "consent", map[string]any{
			"Origin": "claude.ai", "Issuer": "https://mcp.example.net", "CSRF": "csrf",
			"Scopes": []scope{{oauth.ScopeRead, "Read TrueNAS alerts and app updates"}},
			"Optional": []opt{
				{oauth.ScopeAppsUpdate, "Update installed apps (this can restart apps)", "allow_app_updates", "i-refresh", "Lets Claude install app updates you ask for. You can revoke this any time on Connected apps."},
				{oauth.ScopeAppsLogs, "Read app logs (log text leaves the NAS)", "allow_app_logs", "i-eye", "Lets Claude read recent log lines of your apps. Secret-looking values are hidden, but log text still leaves the NAS. You can revoke this any time on Connected apps."},
			},
			"Fields": map[string]string{"client_id": "https://claude.ai/oauth/mcp-oauth-client-metadata", "state": "s"},
		}, false, nil},
		{"connected", "sessions", map[string]any{"CSRF": "csrf", "Msg": "Revoked.",
			"Items": []oauth.SessionInfo{
				{ID: "f1", ClientOrigin: "https://claude.ai", Scope: "truenas:read truenas:apps:update", Created: at("2026-12-12 21:40"), LastUsed: at("2026-12-13 09:02"), LastIP: "192.0.2.41"},
				{ID: "f2", ClientOrigin: "https://claude.ai", Scope: "truenas:read", Created: at("2026-12-10 18:05"), LastUsed: at("2026-12-11 07:44"), LastIP: "198.51.100.7"},
			},
			"Passkeys": []oauth.PasskeyInfo{
				{ID: "p1", ShortID: "a3f9c2e1", Created: at("2026-12-08 19:12"), LastUsed: at("2026-12-13 08:57"), Backup: true},
				{ID: "p2", ShortID: "7be04d55", Created: at("2026-12-09 10:30")},
			},
		}, false, nil},
		{"error", "error", "redirect_uri is not registered for this client.", false, nil},
	}
	if err := os.MkdirAll(filepath.Join(out, "assets"), 0o755); err != nil {
		return err
	}
	for p, b := range web.Assets() {
		if err := os.WriteFile(filepath.Join(out, strings.TrimPrefix(p, "/")), b, 0o644); err != nil {
			return err
		}
	}
	// file:// pages: the absolute, hashed asset URLs become relative paths.
	rel := regexp.MustCompile(`"/(assets/[a-z-]+\.(?:css|svg)|favicon\.svg)\?v=[0-9a-f]+"`)
	for _, pg := range pages {
		for _, theme := range []string{"dark", "light"} {
			var b bytes.Buffer
			if err := site.RenderTheme(&b, pg.tmpl, pg.data, pg.script, theme); err != nil {
				return fmt.Errorf("%s: %w", pg.name, err)
			}
			html := rel.ReplaceAllString(b.String(), `"$1"`)
			// Shots only: stop the entrance animations so that every shot
			// shows the settled page (Chrome's reduced-motion flag also
			// changes the headless viewport; see shots.sh). This static copy
			// is never served, so its inline style does not touch the CSP.
			html = strings.Replace(html, "</head>", "<style>*,*::before,*::after{animation:none!important;transition:none!important}</style>\n</head>", 1)
			if pg.edit != nil {
				html = pg.edit(html)
			}
			if err := os.WriteFile(filepath.Join(out, pg.name+"-"+theme+".html"), []byte(html), 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}

// prefilled is the setup page after passkey.js has read #code= from the
// QR link (the static render runs no script).
func prefilled(s string) string {
	return strings.NewReplacer(
		`class="code-input" name="code"`, `class="code-input filled" value="ABCD-EFGH-IJKL-MNOP" name="code"`,
		`<p class="hint" id="code-hint">`, `<p class="hint" id="code-hint" hidden>`,
		`id="code-hint-qr" hidden>`, `id="code-hint-qr">`,
		`id="aside-qr" aria-labelledby="qh">`, `id="aside-qr" aria-labelledby="qh" hidden>`,
		`id="aside-next" aria-labelledby="nh" hidden>`, `id="aside-next" aria-labelledby="nh">`,
	).Replace(s)
}
