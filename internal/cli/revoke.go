// Package cli holds the operator commands that run against the database
// without the HTTP server (design §3.4, D12).
package cli

import (
	"fmt"
	"io"

	"github.com/corytron/truenas-remote-mcp/internal/oauth"
	"github.com/corytron/truenas-remote-mcp/internal/passkey"
	"github.com/corytron/truenas-remote-mcp/internal/session"
)

// RevokeAll opens the bbolt database at dbPath, revokes every authorization
// family (all access and refresh tokens) and signs out every owner session,
// then reports to out. The database file is locked while the server runs, so
// the server must be stopped first (a docker-run of the same image against
// the same volume works); the lock error says so.
func RevokeAll(dbPath string, out io.Writer) error {
	st, err := oauth.OpenBoltStore(dbPath)
	if err != nil {
		return fmt.Errorf("open %s (is the server still running? stop it first): %w", dbPath, err)
	}
	defer st.Close()
	n, err := oauth.RevokeAll(st)
	if err != nil {
		return err
	}
	ss, err := session.NewBoltStore(st.DB())
	if err != nil {
		return err
	}
	if err := ss.DeleteAll(); err != nil {
		return err
	}
	fmt.Fprintf(out, "revoked %d grant(s) and signed out every owner session\n", n)
	return nil
}

// ResetPasskeys wipes every enrolled passkey and signs out every owner
// session (design 3.5, D23). The next server start prints a new one-time
// setup code. Like RevokeAll it needs the database unlocked: stop the server
// first. OAuth grants are left alone; use RevokeAll as well if the owner's
// session may have been abused.
func ResetPasskeys(dbPath string, out io.Writer) error {
	st, err := oauth.OpenBoltStore(dbPath)
	if err != nil {
		return fmt.Errorf("open %s (is the server still running? stop it first): %w", dbPath, err)
	}
	defer st.Close()
	if err := passkey.Reset(st.DB()); err != nil {
		return err
	}
	ss, err := session.NewBoltStore(st.DB())
	if err != nil {
		return err
	}
	if err := ss.DeleteAll(); err != nil {
		return err
	}
	fmt.Fprintln(out, "removed every passkey and signed out every owner session; the next start prints a new setup code")
	return nil
}
