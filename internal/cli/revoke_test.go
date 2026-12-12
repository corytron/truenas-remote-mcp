package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/oauth"
	"github.com/corytron/truenas-remote-mcp/internal/session"
)

func TestRevokeAll(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	st, err := oauth.OpenBoltStore(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"f1", "f2"} {
		err := st.PutGrant("c-"+id, oauth.Family{ID: id, ClientOrigin: "client.example"},
			oauth.RefreshRecord{Hash: "r-" + id, FamilyID: id},
			oauth.AccessRecord{Hash: "a-" + id, FamilyID: id, Expires: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := st.PutCode(oauth.CodeRecord{Hash: "code1", Expires: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	ss, _ := session.NewBoltStore(st.DB())
	if err := ss.Put("s1", time.Now().Add(time.Hour), time.Now()); err != nil {
		t.Fatal(err)
	}
	// While the server holds the file, the CLI reports it instead of hanging
	// forever; here we close first, as the operator would stop the server.
	st.Close()

	var out bytes.Buffer
	if err := RevokeAll(path, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "revoked 2 grant(s)") {
		t.Fatalf("output %q", out.String())
	}
	st, _ = oauth.OpenBoltStore(path)
	defer st.Close()
	if fams, _ := st.ListFamilies(); len(fams) != 0 {
		t.Fatalf("families left: %v", fams)
	}
	if _, found, _, _ := st.TakeCode("code1"); found {
		t.Fatal("pending authorization code survived")
	}
	if _, ok, _ := st.GetAccess("a-f1"); ok {
		t.Fatal("access token survived")
	}
	ss, _ = session.NewBoltStore(st.DB())
	if ok, _ := ss.Has("s1", time.Now()); ok {
		t.Fatal("owner session survived")
	}
}
