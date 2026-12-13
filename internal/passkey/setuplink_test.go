package passkey_test

import (
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/corytron/truenas-remote-mcp/internal/passkey"
	"github.com/corytron/truenas-remote-mcp/internal/termqr"
)

// Flow A (design §3.5): the plain line, then the link with the code in the
// fragment, then a QR of that same link, all on CodeOut and none in the
// structured log.
func TestSetupLinkAndQR(t *testing.T) {
	e := newEnv(t)
	code := e.setupCode()
	out := e.codes.String()
	link := passkey.SetupLink(origin, code)
	if link != origin+"/sessions#code="+code {
		t.Fatalf("link %q", link)
	}
	if !regexp.MustCompile(`^https://[^/#?]+/sessions#code=[A-Z2-7]{4}(-[A-Z2-7]{4}){3}$`).MatchString(link) {
		t.Fatalf("link format %q", link)
	}
	if !strings.Contains(out, "passkey: or open "+link+"\n") {
		t.Fatalf("no link line in %q", out)
	}
	i := strings.Index(out, "(same link):\n")
	if i < 0 {
		t.Fatalf("no QR header in %q", out)
	}
	want, err := termqr.Matrix(link)
	if err != nil {
		t.Fatal(err)
	}
	if got := termqr.Parse(out[i+len("(same link):\n"):]); !reflect.DeepEqual(got, want) {
		t.Fatal("the logged QR does not decode to the link's symbol")
	}
	if strings.Contains(e.logs.String(), "sessions#code") {
		t.Fatal("setup link leaked into the structured log")
	}
}

// The pages load the shared stylesheet and images, and nothing else is
// loosened: no inline style or script, CSP as before plus style/img 'self'.
func TestPagesCSPAndAssets(t *testing.T) {
	e := newEnv(t)
	resp, err := e.browser().c.Get(e.srv.URL + "/sessions")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	csp := resp.Header.Get("Content-Security-Policy")
	if csp != "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'" {
		t.Fatalf("setup page CSP %q", csp)
	}
	_, page := e.browser().do("GET", "/sessions", "", "")
	for _, bad := range []string{" style=", "<style", "<script>", " onclick="} {
		if strings.Contains(page, bad) {
			t.Fatalf("page has inline %q", bad)
		}
	}
	for _, want := range []string{`href="/assets/app.css?v=`, `src="/assets/logo-mark.svg?v=`, `href="/favicon.svg?v=`, `<script src="/login/passkey.js"></script>`, "Unofficial · not affiliated with iXsystems"} {
		if !strings.Contains(page, want) {
			t.Fatalf("page lacks %q", want)
		}
	}
}
