package oauth

// Go parity for gpu-toolkit tokensim, the GPU Monte Carlo of the token
// lifecycle (design §3.3-3.4, §9 "GPU Monte Carlo"). Each trace is a random
// timeline (authorize, exchange, refresh, Verify, revoke, revoke all, Purge,
// restart, clock jumps) with the outcome the torch port gave for every event
// and the store state after it. The replay drives the real Server
// (grantCode, grantRefresh with its grace cache, Verify, handleRevoke,
// RevokeSession, RevokeAll) over MemStore and BoltStore and compares both.
//
// testdata/tokensim keeps 50 traces. TOKENSIM_TRACES=<dir> replays another
// directory (the 2,000 of a full run) instead.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

type tokTrace struct {
	Name  string    `json:"name"`
	Steps []tokStep `json:"steps"`
}

type tokStep struct {
	Op   string   `json:"op"`
	T    int64    `json:"t"`
	F    int      `json:"f"`
	I    int      `json:"i"`
	Kind int      `json:"kind"`
	Out  string   `json:"out"`
	ID   *int     `json:"id"`
	Fam  []int    `json:"fam"`
	Ref  [][4]int `json:"ref"`
	Acc  [][2]int `json:"acc"`
}

const (
	tokClient   = "https://client.example/meta.json"
	tokVerifier = "vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv"
)

var tokBase = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

type tokPair struct{ access, refresh string }

type tokReplay struct {
	t     *testing.T
	kind  string
	path  string
	store Store
	srv   *Server
	now   time.Time
	pairs map[[2]int]tokPair
	codes map[int]string
}

func (r *tokReplay) open() error {
	if r.kind == "bolt" {
		s, err := OpenBoltStore(r.path)
		if err != nil {
			return err
		}
		r.store = s
	}
	srv, err := New(Config{Issuer: "https://as.example", Resource: "https://as.example/mcp", Store: r.store,
		Owner: fakeOwner{mustMgr()}, Sessions: mustMgr(), Now: func() time.Time { return r.now },
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	r.srv = srv
	return err
}

// restart is a new Server (the grace cache is gone) over the same data; bbolt
// is closed and reopened from its file.
func (r *tokReplay) restart() error {
	if r.kind == "bolt" {
		if err := r.store.Close(); err != nil {
			return err
		}
	}
	return r.open()
}

func famID(f int) string { return fmt.Sprintf("fam-%d", f) }

func (r *tokReplay) step(st tokStep) error {
	r.now = tokBase.Add(time.Duration(st.T) * time.Second)
	got, id := "", -1
	switch st.Op {
	case "noop", "jump":
	case "auth":
		code := fmt.Sprintf("code-%s-%d", r.kind, st.F)
		sum := sha256.Sum256([]byte(tokVerifier))
		r.codes[st.F] = code
		if err := r.store.PutCode(CodeRecord{Hash: hashToken(code), FamilyID: famID(st.F), ClientID: tokClient,
			RedirectURI: testRedirect, Challenge: base64.RawURLEncoding.EncodeToString(sum[:]),
			Resource: "https://as.example/mcp", Scope: "truenas:read", Expires: r.now.Add(r.srv.cfg.CodeTTL)}); err != nil {
			return err
		}
	case "exch":
		resp, e := r.srv.grantCode(map[string]string{"code": r.codes[st.F], "code_verifier": tokVerifier,
			"redirect_uri": testRedirect, "client_id": tokClient}, "192.0.2.1")
		got = "fail"
		if e == nil {
			got, id = "new", 0
			r.pairs[[2]int{st.F, 0}] = tokPair{resp.AccessToken, resp.RefreshToken}
		}
	case "refresh":
		resp, e := r.srv.grantRefresh(map[string]string{"refresh_token": r.pairs[[2]int{st.F, st.I}].refresh,
			"client_id": tokClient}, "192.0.2.1")
		got = "fail"
		if e == nil {
			p := tokPair{resp.AccessToken, resp.RefreshToken}
			got = "new"
			for k, v := range r.pairs {
				if k[0] == st.F && v == p {
					got, id = "grace", k[1]
				}
			}
			if got == "new" {
				id = 0
				for k := range r.pairs {
					if k[0] == st.F && k[1] >= id {
						id = k[1] + 1
					}
				}
				r.pairs[[2]int{st.F, id}] = p
			}
		}
	case "use":
		got = "fail"
		if _, err := r.srv.Verify(r.pairs[[2]int{st.F, st.I}].access); err == nil {
			got = "new"
		}
	case "revoke":
		switch st.Kind {
		case 0:
			_ = r.srv.RevokeSession(context.Background(), famID(st.F)) // "no such session" is fine
		default:
			p := r.pairs[[2]int{st.F, st.I}]
			tok := p.refresh
			if st.Kind == 2 {
				tok = p.access
			}
			req := httptest.NewRequest(http.MethodPost, "/revoke", strings.NewReader(url.Values{"token": {tok}}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			r.srv.handleRevoke(w, req)
			if w.Code != http.StatusOK {
				return fmt.Errorf("/revoke answered %d", w.Code)
			}
		}
	case "revoke_all":
		if _, err := r.srv.RevokeAll(context.Background()); err != nil {
			return err
		}
	case "purge":
		if err := r.store.Purge(r.now); err != nil {
			return err
		}
	case "restart":
		if err := r.restart(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown op %q", st.Op)
	}
	if got != st.Out {
		return fmt.Errorf("%s: outcome %q, the port %q", st.Op, got, st.Out)
	}
	if st.ID != nil && id != *st.ID {
		return fmt.Errorf("%s: token pair %d, the port %d", st.Op, id, *st.ID)
	}
	return r.compare(st)
}

// compare checks the store against the port's state after the step: the
// families, and for every token pair minted so far whether its refresh record
// (with Used and UsedAt) and its access record exist.
func (r *tokReplay) compare(st tokStep) error {
	fams, err := r.store.ListFamilies()
	if err != nil {
		return err
	}
	gotFam := []int{}
	for _, f := range fams {
		var n int
		fmt.Sscanf(f.ID, "fam-%d", &n)
		gotFam = append(gotFam, n)
	}
	sort.Ints(gotFam)
	wantFam := append([]int{}, st.Fam...)
	if !reflect.DeepEqual(gotFam, wantFam) {
		return fmt.Errorf("%s: families %v, the port %v", st.Op, gotFam, wantFam)
	}
	keys := make([][2]int, 0, len(r.pairs))
	for k := range r.pairs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(a, b int) bool { return keys[a][0]*100+keys[a][1] < keys[b][0]*100+keys[b][1] })
	gotRef, gotAcc := [][4]int{}, [][2]int{}
	for _, k := range keys {
		p := r.pairs[k]
		if rec, ok, err := r.store.GetRefresh(hashToken(p.refresh)); err != nil {
			return err
		} else if ok {
			used, at := 0, 0
			if rec.Used {
				used, at = 1, int(rec.UsedAt.Sub(tokBase)/time.Second)
			}
			gotRef = append(gotRef, [4]int{k[0], k[1], used, at})
		}
		if _, ok, err := r.store.GetAccess(hashToken(p.access)); err != nil {
			return err
		} else if ok {
			gotAcc = append(gotAcc, [2]int{k[0], k[1]})
		}
	}
	wantRef, wantAcc := append([][4]int{}, st.Ref...), append([][2]int{}, st.Acc...)
	if !reflect.DeepEqual(gotRef, wantRef) {
		return fmt.Errorf("%s: refresh records %v, the port %v", st.Op, gotRef, wantRef)
	}
	if !reflect.DeepEqual(gotAcc, wantAcc) {
		return fmt.Errorf("%s: access records %v, the port %v", st.Op, gotAcc, wantAcc)
	}
	return nil
}

func replayTokTrace(t *testing.T, kind string, tr tokTrace) error {
	r := &tokReplay{t: t, kind: kind, pairs: map[[2]int]tokPair{}, codes: map[int]string{}}
	if kind == "bolt" {
		r.path = filepath.Join(t.TempDir(), "oauth.db")
	} else {
		r.store = NewMemStore()
	}
	if err := r.open(); err != nil {
		return err
	}
	defer func() { r.store.Close() }()
	for n, st := range tr.Steps {
		if err := r.step(st); err != nil {
			return fmt.Errorf("step %d: %w", n, err)
		}
	}
	return nil
}

func TestTokensimTraces(t *testing.T) {
	dir := "testdata/tokensim"
	if d := os.Getenv("TOKENSIM_TRACES"); d != "" {
		dir = d
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if len(files) == 0 {
		t.Fatalf("no traces under %s", dir)
	}
	steps := 0
	for _, kind := range []string{"mem", "bolt"} {
		bad := 0
		for _, fn := range files {
			b, err := os.ReadFile(fn)
			if err != nil {
				t.Fatal(err)
			}
			var tr tokTrace
			if err := json.Unmarshal(b, &tr); err != nil {
				t.Fatalf("%s: %v", fn, err)
			}
			if kind == "mem" {
				steps += len(tr.Steps)
			}
			if err := replayTokTrace(t, kind, tr); err != nil {
				bad++
				if bad <= 5 {
					t.Errorf("%s %s: %v", kind, tr.Name, err)
				}
			}
		}
		t.Logf("%s: %d traces (%d steps), %d mismatching", kind, len(files), steps, bad)
	}
}
