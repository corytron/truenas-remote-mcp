package termqr

import (
	"reflect"
	"strings"
	"testing"

	"github.com/boombuler/barcode/qr"
)

const link = "https://mcp.example.net/sessions#code=ABCD-EFGH-IJKL-MNOP"

// The drawing decodes back to exactly the encoder's matrix, so a phone sees
// the same symbol the encoder produced.
func TestRenderRoundTrip(t *testing.T) {
	out, err := Render(link)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := Matrix(link)
	if got := Parse(out); !reflect.DeepEqual(got, m) {
		t.Fatalf("drawing does not round-trip (got %dx%d, want %dx%d)", len(got), len(got[0]), len(m), len(m[0]))
	}
	// Version 4 (33 modules) plus the quiet zone on both sides.
	if len(m) != 33 {
		t.Fatalf("link encodes as %d modules, want 33 (version 4, EC M)", len(m))
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if w := len([]rune(lines[0])); w != 33+2*Quiet || len(lines) != (w+1)/2 {
		t.Fatalf("drawing is %d columns by %d lines", w, len(lines))
	}
	// The quiet zone is drawn (light, as full blocks) on the first line.
	if strings.Trim(lines[0], "█") != "" {
		t.Fatalf("top quiet zone not solid: %q", lines[0])
	}
}

// Cross-check against the library directly: same content, same matrix, and
// the encoder reports the content it was given.
func TestMatrixMatchesEncoder(t *testing.T) {
	c, err := qr.Encode(link, qr.M, qr.Auto)
	if err != nil {
		t.Fatal(err)
	}
	if c.Content() != link {
		t.Fatalf("content %q", c.Content())
	}
	m, _ := Matrix(link)
	if !reflect.DeepEqual(modules(c), m) {
		t.Fatal("matrix differs from the encoder's")
	}
	// Finder pattern in the top-left corner: a dark 7x7 ring.
	for i := 0; i < 7; i++ {
		if !m[0][i] || !m[6][i] || !m[i][0] || !m[i][6] || m[1][1+i%5] {
			t.Fatal("no finder pattern at the top left")
		}
	}
}
