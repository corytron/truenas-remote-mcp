package oauth

import (
	"fmt"
	"html/template"
	"net/http"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/session"
)

// RevokeAll revokes every authorization family in st and returns how many
// were removed. It is what the `revoke --all` CLI calls (design §3.4, D12);
// the CLI also clears owner sessions (internal/cli).
func RevokeAll(st Store) (int, error) {
	// Codes first, so nothing pending can be exchanged into a new family
	// after the families are listed.
	if err := st.DeleteCodes(); err != nil {
		return 0, err
	}
	fams, err := st.ListFamilies()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, f := range fams {
		ok, err := st.RevokeFamily(f.ID)
		if err != nil {
			return n, err
		}
		if ok {
			n++
		}
	}
	return n, nil
}

// PasskeyInfo describes one enrolled passkey on the /sessions page.
type PasskeyInfo struct {
	ID       string // full credential ID, posted back to remove it
	ShortID  string
	Created  time.Time
	LastUsed time.Time
	Backup   bool
}

// PasskeyManager is optionally implemented by the OwnerAuthenticator so that
// /sessions can list and remove passkeys. RemovePasskey must refuse to remove
// the last one.
type PasskeyManager interface {
	ListPasskeys() ([]PasskeyInfo, error)
	RemovePasskey(id string) error
}

func (s *Server) mountSessions(mux *http.ServeMux) {
	h := func(f http.HandlerFunc) http.Handler { return s.limiter.Middleware(f) }
	mux.Handle("GET /sessions", h(s.handleSessions))
	mux.Handle("POST /sessions/revoke", h(s.sessionsAction("revoke")))
	mux.Handle("POST /sessions/revoke-all", h(s.sessionsAction("revoke-all")))
	mux.Handle("POST /sessions/passkey/remove", h(s.sessionsAction("passkey-remove")))
	mux.Handle("POST /sessions/signout", h(s.sessionsAction("signout")))
	mux.Handle("POST /sessions/signout-all", h(s.sessionsAction("signout-all")))
}

var sessionsTmpl = template.Must(template.New("sessions").Funcs(template.FuncMap{
	"ts": func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return t.UTC().Format("2006-01-02 15:04 UTC")
	},
}).Parse(`<!doctype html><meta charset="utf-8">
<title>Connected apps</title>
<h1>Connected apps</h1>
{{if .Msg}}<p><strong>{{.Msg}}</strong></p>{{end}}
{{if .Items}}<table border="1" cellpadding="4">
<tr><th>Client</th><th>Scope</th><th>Created</th><th>Last used</th><th>Last IP</th><th></th></tr>
{{range .Items}}<tr><td>{{.ClientOrigin}}</td><td>{{.Scope}}</td><td>{{ts .Created}}</td><td>{{ts .LastUsed}}</td><td>{{.LastIP}}</td>
<td><form method="post" action="/sessions/revoke"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><button>Revoke</button></form></td></tr>
{{end}}</table>
<form method="post" action="/sessions/revoke-all"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>Revoke all</button></form>
{{else}}<p>No connected apps.</p>{{end}}
{{if .Passkeys}}<h2>Passkeys</h2>
<table border="1" cellpadding="4">
<tr><th>ID</th><th>Created</th><th>Last used</th><th>Synced</th><th></th></tr>
{{range .Passkeys}}<tr><td><code>{{.ShortID}}</code></td><td>{{ts .Created}}</td><td>{{ts .LastUsed}}</td><td>{{if .Backup}}yes{{else}}no{{end}}</td>
<td><form method="post" action="/sessions/passkey/remove"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><button>Remove</button></form></td></tr>
{{end}}</table>
{{end}}<h2>This browser</h2>
<form method="post" action="/sessions/signout"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>Sign out</button></form>
<form method="post" action="/sessions/signout-all"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>Sign out everywhere</button></form>
<p><a href="/login/add">Add another passkey</a></p>`))

func (s *Server) renderSessions(w http.ResponseWriter, r *http.Request, sess session.Session, msg string) {
	items, err := s.ListSessions(r.Context())
	if err != nil {
		s.log.Error("oauth: list sessions", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var pks []PasskeyInfo
	if pm, ok := s.cfg.Owner.(PasskeyManager); ok {
		if pks, err = pm.ListPasskeys(); err != nil {
			s.log.Error("oauth: list passkeys", "err", err)
		}
	}
	pageHeaders(w)
	// form-action 'self' only here: on the consent page it would block the
	// redirect back to the client.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	_ = sessionsTmpl.Execute(w, map[string]any{"Items": items, "Passkeys": pks, "CSRF": s.cfg.Sessions.CSRFToken(sess), "Msg": msg})
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.cfg.Owner.SignedIn(r)
	if !ok {
		s.cfg.Owner.Begin(w, r, "/sessions")
		return
	}
	s.renderSessions(w, r, sess, "")
}

// sessionsAction handles the CSRF-protected POSTs of the /sessions page.
func (s *Server) sessionsAction(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		sess, ok := s.cfg.Owner.SignedIn(r)
		if !ok {
			http.Error(w, "sign in required", http.StatusUnauthorized)
			return
		}
		if !s.cfg.Sessions.CheckCSRF(sess, r.PostForm.Get("csrf")) {
			http.Error(w, "bad CSRF token", http.StatusForbidden)
			return
		}
		var msg string
		var err error
		switch kind {
		case "revoke":
			err = s.RevokeSession(r.Context(), r.PostForm.Get("id"))
			msg = "Revoked."
			s.log.Info("oauth: owner revoked a grant", "family", r.PostForm.Get("id"))
		case "revoke-all":
			var n int
			n, err = s.RevokeAll(r.Context())
			msg = fmt.Sprintf("Revoked %d.", n)
			s.log.Info("oauth: owner revoked all grants", "count", n)
		case "passkey-remove":
			pm, ok := s.cfg.Owner.(PasskeyManager)
			if !ok {
				err = fmt.Errorf("passkeys not manageable")
			} else {
				err = pm.RemovePasskey(r.PostForm.Get("id"))
			}
			msg = "Passkey removed."
			s.log.Warn("oauth: owner removed a passkey", "ok", err == nil)
		case "signout":
			err = s.cfg.Sessions.Revoke(sess)
			s.cfg.Sessions.Clear(w)
			if err == nil {
				http.Redirect(w, r, "/", http.StatusSeeOther)
				return
			}
		case "signout-all":
			err = s.cfg.Sessions.RevokeAll()
			s.cfg.Sessions.Clear(w)
			if err == nil {
				http.Redirect(w, r, "/", http.StatusSeeOther)
				return
			}
		}
		if err != nil {
			s.log.Error("oauth: sessions action", "action", kind, "err", err)
			msg = "That did not work."
			if kind == "passkey-remove" {
				msg = "Passkey not removed: " + err.Error()
			}
		}
		s.renderSessions(w, r, sess, msg)
	}
}
