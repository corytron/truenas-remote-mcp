// Package web holds the owner pages' shared layout, templates and static
// assets (design §3.4, §3.5). Templates and assets are embedded; assets are
// served same-origin with a content-hash query so that pages need only
// `style-src 'self'; img-src 'self'` beyond `default-src 'none'`.
package web

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
	"unicode"
)

//go:embed assets templates
var files embed.FS

// CSPAssets is what every page adds to its Content-Security-Policy for the
// stylesheet, the logo and the favicon. Nothing else: no inline style, no
// inline script, no other origin.
const CSPAssets = "style-src 'self'; img-src 'self'"

// Site is what the shared layout and the status strip show. Every field is
// data the server already has; a zero Site renders a plain layout.
type Site struct {
	Version    string      // build version, shown in the footer and strip
	Host       string      // public hostname, shown in the top bar
	NAS        func() bool // reports the TrueNAS session as connected; nil hides the tile
	AppUpdates bool        // TRUENAS_MCP_ENABLE_APP_UPDATES
}

// asset is one embedded static file.
type asset struct {
	body  []byte
	ctype string
	hash  string
}

var (
	assets = map[string]asset{} // keyed by served path
	pages  = map[string]*template.Template{}
	sprite template.HTML
)

func init() {
	types := map[string]string{".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon"}
	for _, n := range []string{"app.css", "icons.svg", "logo-mark.svg", "favicon.svg", "favicon.ico", "apple-touch-icon.png", "icon-256.png", "icon-512.png"} {
		b, err := files.ReadFile("assets/" + n)
		if err != nil {
			panic(err)
		}
		sum := sha256.Sum256(b)
		assets[servedPath(n)] = asset{body: b, ctype: types[path.Ext(n)], hash: hex.EncodeToString(sum[:4])}
	}
	// The sprite is inlined in every page: <use href="#i-…"> then needs no
	// CSP directive. It is our own embedded file, so it is trusted markup.
	icons := string(assets["/assets/icons.svg"].body)
	sprite = template.HTML(strings.Replace(icons, "<svg ", `<svg class="vh" aria-hidden="true" focusable="false" `, 1)) //nolint:gosec // embedded, trusted

	funcs := template.FuncMap{
		"asset":  AssetURL,
		"sprite": func() template.HTML { return sprite },
		"ts": func(t time.Time) string {
			if t.IsZero() {
				return "never"
			}
			return t.UTC().Format("2006-01-02 15:04 UTC")
		},
		// host turns an origin or URL into its host; a bare host passes through.
		"host": func(s string) string {
			if u, err := url.Parse(s); err == nil && u.Host != "" {
				return u.Host
			}
			return s
		},
		"scopes": scopeChips,
		"initial": func(s string) string {
			if u, err := url.Parse(s); err == nil && u.Host != "" {
				s = u.Host
			}
			for _, r := range s {
				return string(unicode.ToUpper(r))
			}
			return "?"
		},
	}
	layout := template.Must(template.New("layout.html").Funcs(funcs).ParseFS(files, "templates/layout.html"))
	names, _ := fs.Glob(files, "templates/*.html")
	for _, n := range names {
		base := path.Base(n)
		if base == "layout.html" {
			continue
		}
		pages[strings.TrimSuffix(base, ".html")] = template.Must(template.Must(layout.Clone()).ParseFS(files, n))
	}
}

// AssetURL is the served URL of an embedded asset ("app.css",
// "favicon.svg"), with its content hash as a cache-busting query.
func AssetURL(name string) string {
	p := servedPath(name)
	a, ok := assets[p]
	if !ok {
		panic("web: unknown asset " + name)
	}
	return p + "?v=" + a.hash
}

// rootAssets are served at the site root, where browsers and favicon
// fetchers look for them (#68); the rest live under /assets/.
var rootAssets = map[string]bool{"favicon.svg": true, "favicon.ico": true, "apple-touch-icon.png": true}

func servedPath(name string) string {
	if rootAssets[name] {
		return "/" + name
	}
	return "/assets/" + name
}

// IconURLs are the served paths of the connector icon at 256 and 512 px,
// for the MCP server info (#68).
var IconURLs = [...]string{"/assets/icon-256.png", "/assets/icon-512.png"}

// view is what the layout executes against.
type view struct {
	Site   Site
	Page   any
	Script bool   // include /login/passkey.js
	Theme  string // forced theme for tools/pageshots only; the server leaves it empty
}

// Render writes page (a template name under templates/) inside the shared
// layout. script adds the same-origin passkey.js.
func (s *Site) Render(w io.Writer, page string, data any, script bool) error {
	return s.render(w, page, data, script, "")
}

// RenderTheme is Render with a forced colour theme ("dark" or "light"), for
// the visual-regression tool only (design §8).
func (s *Site) RenderTheme(w io.Writer, page string, data any, script bool, theme string) error {
	return s.render(w, page, data, script, theme)
}

func (s *Site) render(w io.Writer, page string, data any, script bool, theme string) error {
	t, ok := pages[page]
	if !ok {
		return fmt.Errorf("web: unknown page %q", page)
	}
	site := Site{Version: "dev"}
	if s != nil {
		site = *s
		if site.Version == "" {
			site.Version = "dev"
		}
	}
	// Render to a buffer so that a template error never sends half a page.
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", view{Site: site, Page: data, Script: script, Theme: theme}); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}

// Assets returns the embedded asset files by served path, for tools/pageshots.
func Assets() map[string][]byte {
	m := make(map[string][]byte, len(assets))
	for p, a := range assets {
		m[p] = a.body
	}
	return m
}

// AssetHandler serves the embedded assets: /assets/* (stylesheet, sprite,
// logo, icon PNGs), /favicon.svg, /favicon.ico and /apple-touch-icon.png. The URLs carry a content hash, so
// responses are cacheable for a year.
func AssetHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a, ok := assets[r.URL.Path]
		if !ok || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
			http.NotFound(w, r)
			return
		}
		h := w.Header()
		h.Set("Content-Type", a.ctype)
		h.Set("X-Content-Type-Options", "nosniff")
		// Long-lived only for the URL the pages use; any other ?v= may be
		// an old or guessed version and must be revalidated.
		if r.URL.Query().Get("v") == a.hash {
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			h.Set("Cache-Control", "no-cache")
		}
		h.Set("ETag", `"`+a.hash+`"`)
		// An SVG opened directly runs nothing and loads nothing.
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		if r.Header.Get("If-None-Match") == `"`+a.hash+`"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(a.body)
	})
}

// AssetPaths are the paths AssetHandler serves, for registering on a mux.
func AssetPaths() []string {
	return []string{"GET /assets/", "GET /favicon.svg", "GET /favicon.ico", "GET /apple-touch-icon.png"}
}

// chip is one scope on the Connected apps page: a short label, with the raw
// scope name as its title.
type chip struct {
	Name, Label string
	Warn        bool
}

var chipLabels = map[string]string{
	"truenas:read":         "Read",
	"truenas:apps:update":  "Update apps",
	"truenas:apps:logs":    "Read app logs",
	"truenas:apps:control": "Control apps",
	"offline_access":       "Stay connected",
}

func scopeChips(scope string) []chip {
	var out []chip
	for _, sc := range strings.Fields(scope) {
		l := chipLabels[sc]
		if l == "" {
			l = sc
		}
		out = append(out, chip{Name: sc, Label: l, Warn: sc == "truenas:apps:update" || sc == "truenas:apps:logs" || sc == "truenas:apps:control"})
	}
	return out
}
