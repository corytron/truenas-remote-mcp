package oauth

import (
	"fmt"
	"net/http"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/session"
	"github.com/corytron/truenas-remote-mcp/internal/web"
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

func (s *Server) renderSessions(w http.ResponseWriter, r *http.Request, sess session.Session, msg string, bad bool) {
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
	w.Header().Set("Content-Security-Policy", "default-src 'none'; "+web.CSPAssets+"; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	_ = s.cfg.Site.Render(w, "sessions", map[string]any{"Items": items, "Passkeys": pks, "CSRF": s.cfg.Sessions.CSRFToken(sess), "Msg": msg, "MsgBad": bad}, false)
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.cfg.Owner.SignedIn(r)
	if !ok {
		s.cfg.Owner.Begin(w, r, "/sessions")
		return
	}
	s.renderSessions(w, r, sess, "", false)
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
		s.renderSessions(w, r, sess, msg, err != nil)
	}
}
