// Package termqr draws a QR code as Unicode half-blocks for a terminal or a
// log viewer (design §3.5, flow A). The matrix comes from
// github.com/boombuler/barcode (MIT, no dependencies); the drawing is ours.
package termqr

import (
	"strings"

	"github.com/boombuler/barcode"
	"github.com/boombuler/barcode/qr"
)

// Quiet is the quiet zone, in modules, drawn around the code (the QR
// standard asks for four).
const Quiet = 4

// Matrix encodes s (byte mode, error correction M) and returns its modules,
// true for dark, without a quiet zone.
func Matrix(s string) ([][]bool, error) {
	c, err := qr.Encode(s, qr.M, qr.Auto)
	if err != nil {
		return nil, err
	}
	return modules(c), nil
}

func modules(c barcode.Barcode) [][]bool {
	b := c.Bounds()
	m := make([][]bool, b.Dy())
	for y := range m {
		m[y] = make([]bool, b.Dx())
		for x := range m[y] {
			r, _, _, _ := c.At(b.Min.X+x, b.Min.Y+y).RGBA()
			m[y][x] = r < 0x8000
		}
	}
	return m
}

// Render returns s as a QR code in half-blocks, two module rows per text
// line, each line ending in a newline. It is drawn for a dark background, as
// in TrueNAS's log viewer and most terminals: light modules (and the quiet
// zone) are block characters and dark modules are spaces.
func Render(s string) (string, error) {
	m, err := Matrix(s)
	if err != nil {
		return "", err
	}
	return draw(m), nil
}

func draw(m [][]bool) string {
	n := len(m) + 2*Quiet
	light := func(x, y int) bool {
		x, y = x-Quiet, y-Quiet
		if y < 0 || y >= len(m) || x < 0 || x >= len(m[y]) {
			return y < len(m)+Quiet // the quiet zone is light; past the bottom edge is blank
		}
		return !m[y][x]
	}
	var b strings.Builder
	for y := 0; y < n; y += 2 {
		for x := 0; x < n; x++ {
			top := light(x, y)
			bot := y+1 < n && light(x, y+1)
			switch {
			case top && bot:
				b.WriteRune('█')
			case top:
				b.WriteRune('▀')
			case bot:
				b.WriteRune('▄')
			default:
				b.WriteByte(' ')
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// Parse reads a drawing made by Render back into modules (true for dark),
// without the quiet zone. Tests use it to check the drawing round-trips.
func Parse(s string) [][]bool {
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	var rows [][]bool
	for _, l := range lines {
		r := []rune(l)
		top, bot := make([]bool, len(r)), make([]bool, len(r))
		for i, c := range r {
			top[i] = c == '█' || c == '▀'
			bot[i] = c == '█' || c == '▄'
		}
		rows = append(rows, top, bot)
	}
	n := len([]rune(lines[0]))
	rows = rows[:n] // an odd size leaves a blank half-row at the bottom
	out := make([][]bool, 0, n-2*Quiet)
	for y := Quiet; y < n-Quiet; y++ {
		row := make([]bool, 0, n-2*Quiet)
		for x := Quiet; x < n-Quiet; x++ {
			row = append(row, !rows[y][x])
		}
		out = append(out, row)
	}
	return out
}
