// Command contract-setup creates the restricted TrueNAS identity of design
// §4 on any TrueNAS SCALE 25.10 instance, using admin credentials from the
// environment: a local group, a privilege with only ALERT_LIST_READ and
// APPS_READ (or APPS_WRITE with -apps-write, for app updates, D27), a
// no-shell user, and an API key with expires_at. It prints the
// TRUENAS_CONTRACT_* variables for test/contract on stdout (the key is
// shown once). Only point it at a disposable instance (issue #8).
//
//	TRUENAS_ADMIN_URL   https://host[:port]
//	TRUENAS_ADMIN_USER  admin login (default "admin")
//	TRUENAS_ADMIN_PASSWORD
//	contract-setup               create everything (APPS_READ)
//	contract-setup -apps-write   create everything with APPS_WRITE instead
//	contract-setup revoke ID     delete API key ID (printed on create, stderr)
package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/coder/websocket"
)

const (
	groupName  = "truenas-mcp"
	privName   = "truenas-mcp"
	userName   = "truenas-mcp"
	keyName    = "truenas-mcp-contract"
	keyTTLDays = 30
)

type rpc struct {
	c  *websocket.Conn
	id int
}

func (r *rpc) call(ctx context.Context, method string, params ...any) (json.RawMessage, error) {
	r.id++
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": r.id, "method": method, "params": params})
	if err := r.c.Write(ctx, websocket.MessageText, b); err != nil {
		return nil, err
	}
	for {
		_, msg, err := r.c.Read(ctx)
		if err != nil {
			return nil, err
		}
		var f struct {
			ID     *int            `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Message string `json:"message"`
				Data    any    `json:"data"`
			} `json:"error"`
		}
		if json.Unmarshal(msg, &f) != nil || f.ID == nil || *f.ID != r.id {
			continue
		}
		if f.Error != nil {
			return nil, fmt.Errorf("%s: %s", method, f.Error.Message)
		}
		return f.Result, nil
	}
}

func die(err error) {
	fmt.Fprintln(os.Stderr, "contract-setup:", err)
	os.Exit(1)
}

func main() {
	appsWrite := flag.Bool("apps-write", false, "grant APPS_WRITE (app updates, D27) instead of APPS_READ")
	flag.Parse()
	appsRole := "APPS_READ"
	if *appsWrite {
		appsRole = "APPS_WRITE"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	base := os.Getenv("TRUENAS_ADMIN_URL")
	u, err := url.Parse(base)
	if err != nil || base == "" {
		die(fmt.Errorf("set TRUENAS_ADMIN_URL=https://host[:port]"))
	}
	admin := os.Getenv("TRUENAS_ADMIN_USER")
	if admin == "" {
		admin = "admin"
	}
	var fp string
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // disposable instance, fingerprint is printed for pinning
		VerifyConnection: func(cs tls.ConnectionState) error {
			s := sha256.Sum256(cs.PeerCertificates[0].Raw)
			fp = hex.EncodeToString(s[:])
			return nil
		},
	}}}
	wsURL := "wss://" + u.Host + "/api/current"
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPClient: hc})
	if err != nil {
		die(err)
	}
	defer conn.CloseNow()
	r := &rpc{c: conn}
	res, err := r.call(ctx, "auth.login_ex", map[string]string{
		"mechanism": "PASSWORD_PLAIN", "username": admin, "password": os.Getenv("TRUENAS_ADMIN_PASSWORD"),
	})
	if err != nil {
		die(err)
	}
	if string(res) == "" || !contains(res, "SUCCESS") {
		die(fmt.Errorf("admin login not successful: %.200s", res))
	}

	if args := flag.Args(); len(args) == 2 && args[0] == "revoke" {
		var id int
		fmt.Sscan(args[1], &id)
		if _, err := r.call(ctx, "api_key.delete", id); err != nil {
			die(err)
		}
		fmt.Fprintln(os.Stderr, "revoked API key", id)
		return
	}

	// Group.
	res, err = r.call(ctx, "group.create", map[string]any{"name": groupName, "smb": false})
	if err != nil {
		die(err)
	}
	var gid int
	json.Unmarshal(res, &gid) // group.create returns the db id
	res, err = r.call(ctx, "group.query", [][]any{{"id", "=", gid}})
	if err != nil {
		die(err)
	}
	var groups []struct {
		ID  int `json:"id"`
		GID int `json:"gid"`
	}
	json.Unmarshal(res, &groups)
	if len(groups) != 1 {
		die(fmt.Errorf("group %d not found after create", gid))
	}
	// Privilege: only the two roles, no web shell.
	if _, err = r.call(ctx, "privilege.create", map[string]any{
		"name": privName, "local_groups": []int{groups[0].GID}, "ds_groups": []any{},
		"roles": []string{"ALERT_LIST_READ", appsRole}, "web_shell": false,
	}); err != nil {
		die(err)
	}
	// User: no shell, no password, member of the group only.
	if _, err = r.call(ctx, "user.create", map[string]any{
		"username": userName, "full_name": "truenas-remote-mcp (contract test)",
		"group_create": false, "group": groups[0].ID, "groups": []int{},
		"password_disabled": true, "shell": "/usr/sbin/nologin", "smb": false,
		"home": "/var/empty", "ssh_password_enabled": false,
	}); err != nil {
		die(err)
	}
	// API key with expires_at.
	exp := time.Now().Add(keyTTLDays * 24 * time.Hour).UnixMilli()
	res, err = r.call(ctx, "api_key.create", map[string]any{
		"name": keyName, "username": userName, "expires_at": map[string]int64{"$date": exp},
	})
	if err != nil {
		die(err)
	}
	var key struct {
		ID  int    `json:"id"`
		Key string `json:"key"`
	}
	json.Unmarshal(res, &key)
	fmt.Fprintln(os.Stderr, "created API key id", key.ID, "(revoke: contract-setup revoke ID)")
	fmt.Printf("TRUENAS_CONTRACT_URL=wss://%s/api/current\nTRUENAS_CONTRACT_USER=%s\nTRUENAS_CONTRACT_KEY=%s\nTRUENAS_CONTRACT_FINGERPRINT=%s\n", u.Host, userName, key.Key, fp)
	if *appsWrite {
		fmt.Println("TRUENAS_CONTRACT_APPS_WRITE=1")
	}
}

func contains(b json.RawMessage, s string) bool {
	return len(b) > 0 && json.Valid(b) && indexOf(string(b), s) >= 0
}

func indexOf(h, n string) int {
	for i := 0; i+len(n) <= len(h); i++ {
		if h[i:i+len(n)] == n {
			return i
		}
	}
	return -1
}
