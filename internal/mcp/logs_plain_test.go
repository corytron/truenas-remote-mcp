package mcp

import "testing"

// FuzzCleanLogLineFastPath: the shortcut for plain lines gives exactly what
// the full cleaning gives.
func FuzzCleanLogLineFastPath(f *testing.F) {
	for _, s := range []string{
		"", "Dec 22 10:00:00 nas kernel: SPICE Worker[1]: segfault at 7f65", "a\tb",
		"PASSWORD=x", "my_Api-Key: x", "pwd: x", "x pass = 'a b'", "Authorization: Basic x", "BEARER abc",
		"http://u:p@h/", "\x1b[31mred", "pa\u017f\u017fword=x", "to\u212aen=x", "private_key=x", "credentials: x", "\x7f", "\xff",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > maxLogLineScan {
			t.Skip()
		}
		if got, want := CleanLogLine(s), cleanLogLineFull(s); got != want {
			t.Fatalf("%q: fast %q, full %q", s, got, want)
		}
	})
}
