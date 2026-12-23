package hostlog

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func ny(t *testing.T) *time.Location {
	t.Helper()
	l, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestSyslogTimeYearAndZone(t *testing.T) {
	loc := ny(t)
	for _, c := range []struct {
		name, line string
		now        time.Time
		want       string
	}{
		{"same year, winter zone", "Dec 22 10:31:07 nas kernel: x", time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC), "2026-12-22T15:31:07Z"},
		{"summer zone (EDT)", "Jul  4 10:00:00 nas kernel: x", time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC), "2026-07-04T14:00:00Z"},
		// Read on Jan 2: a Dec 31 line is last year's.
		{"across new year", "Dec 31 23:59:59 nas kernel: x", time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC), "2027-01-01T04:59:59Z"},
		{"after new year", "Jan  1 00:00:05 nas kernel: x", time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC), "2027-01-01T05:00:05Z"},
		// Local midnight already passed in the zone but not in UTC.
		{"now in UTC is next day", "Dec 31 20:00:00 nas kernel: x", time.Date(2027, 1, 1, 2, 0, 0, 0, time.UTC), "2027-01-01T01:00:00Z"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, ok := Parser{Source: SourceKernel, Loc: loc, Now: c.now}.Time(c.line)
			if !ok || got.Format(time.RFC3339) != c.want {
				t.Fatalf("got %v %v, want %s", got, ok, c.want)
			}
		})
	}
	p := Parser{Source: SourceKernel, Loc: loc, Now: time.Now()}
	for _, bad := range []string{"", "no time here", "Feb 31 10:00:00 nas x", "Xyz 12 10:00:00 nas x"} {
		if _, ok := p.Time(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestQEMUTime(t *testing.T) {
	p := Parser{Source: SourceVM, Now: time.Now()}
	for line, want := range map[string]string{
		"2026-12-22 15:31:09.108+0000: shutting down, reason=crashed":                  "2026-12-22T15:31:09Z",
		"2026-12-20T16:32:17.101546Z qemu-system-x86_64: terminating on signal 15 ...": "2026-12-20T16:32:17Z",
		"2026-12-22 15:31:09.108+0100: x":                                              "2026-12-22T14:31:09Z",
	} {
		got, ok := p.Time(line)
		if !ok || got.Format(time.RFC3339) != want {
			t.Errorf("%q = %v %v, want %s", line, got, ok, want)
		}
	}
	for _, l := range []string{"-name guest=x \\", "HOME=/x \\", "starting up libvirt"} {
		if _, ok := p.Time(l); ok {
			t.Errorf("%q parsed", l)
		}
	}
}

func TestLocation(t *testing.T) {
	if l, err := Location("", "America/New_York"); err != nil || l.String() != "America/New_York" {
		t.Fatalf("%v %v", l, err)
	}
	if l, err := Location("Europe/Paris", "America/New_York"); err != nil || l.String() != "Europe/Paris" {
		t.Fatalf("TZ must win: %v %v", l, err)
	}
	if _, err := Location("", ""); err == nil {
		t.Fatal("no zone")
	}
	if _, err := Location("Not/AZone", ""); err == nil {
		t.Fatal("bad zone")
	}
}

func writeLog(t *testing.T, dir, name string, lines []string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.Join(lines, "\n")+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
}

func syslogLines(day int, n int) []string {
	var out []string
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("Dec %2d 10:%02d:00 nas kernel: line %d-%d", day, i%60, day, i))
	}
	return out
}

// collect reads and returns the lines oldest first.
func collect(files []*os.File, r Request) (Result, []Line) {
	var rev []Line
	res, err := ReadOpen(files, r, func(l Line) bool { rev = append(rev, l); return true })
	if err != nil {
		panic(err)
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return res, rev
}

func collectBytes(data []byte, cut bool, r Request) (Result, []Line) {
	var rev []Line
	res := ReadBytes(data, cut, r, func(l Line) bool { rev = append(rev, l); return true })
	return res, rev
}

func rq(lines int, since time.Time) Request {
	return Request{Lines: lines, Since: since, P: Parser{Source: SourceKernel, Loc: time.UTC, Now: time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)}}
}

func TestReadFilesRotation(t *testing.T) {
	dir := t.TempDir()
	writeLog(t, dir, "kern.log", syslogLines(22, 3))
	writeLog(t, dir, "kern.log.1", syslogLines(21, 3))
	cur, err := OpenLog(dir, SourceKernel, false)
	if err != nil {
		t.Fatal(err)
	}
	defer cur.Close()
	old, err := OpenLog(dir, SourceKernel, true)
	if err != nil || old == nil {
		t.Fatal(err)
	}
	defer old.Close()

	res, ls := collect([]*os.File{cur, old}, rq(100, time.Time{}))
	if len(ls) != 6 || ls[0].Text != "Dec 21 10:00:00 nas kernel: line 21-0" || !strings.HasSuffix(ls[5].Text, "line 22-2") {
		t.Fatalf("lines = %+v", ls)
	}
	if res.SizeStop || res.Scanned != 6 {
		t.Fatal("size stop")
	}
	// 4 lines: the 3 of the current file and the newest of the rotated one.
	_, ls = collect([]*os.File{cur, old}, rq(4, time.Time{}))
	if len(ls) != 4 || !strings.HasSuffix(ls[0].Text, "line 21-2") {
		t.Fatalf("lines = %+v", ls)
	}
	// since stops inside the rotated file: only Dec 22 and the last Dec 21 line.
	since := time.Date(2026, 12, 21, 10, 2, 0, 0, time.UTC)
	_, ls = collect([]*os.File{cur, old}, rq(100, since))
	if len(ls) != 4 || !strings.HasSuffix(ls[0].Text, "line 21-2") {
		t.Fatalf("since: %+v", ls)
	}
	// A missing rotation is not an error.
	os.Remove(filepath.Join(dir, "kern.log.1"))
	if f, err := OpenLog(dir, SourceKernel, true); f != nil || err != nil {
		t.Fatalf("missing .1: %v %v", f, err)
	}
}

func TestTailLongFileAcrossChunks(t *testing.T) {
	dir := t.TempDir()
	var lines []string
	for i := 0; i < 5000; i++ {
		lines = append(lines, fmt.Sprintf("Dec 22 10:00:00 nas kernel: row %05d %s", i, strings.Repeat("x", 40)))
	}
	writeLog(t, dir, "syslog", lines)
	f, err := OpenLog(dir, SourceSystem, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	_, ls := collect([]*os.File{f}, rq(4000, time.Time{}))
	if len(ls) != 4000 {
		t.Fatalf("%d lines", len(ls))
	}
	for i, l := range ls { // every line whole, in order, across 64 KiB chunk edges
		want := fmt.Sprintf("row %05d", 1000+i)
		if !strings.Contains(l.Text, want) || !strings.HasSuffix(l.Text, strings.Repeat("x", 40)) {
			t.Fatalf("line %d = %q", i, l.Text)
		}
	}
}

func TestSizeStop(t *testing.T) {
	// ReadBytes: a cut log that is read to its start without reaching since is a size stop.
	data := []byte(strings.Join([]string{"2026-12-22 15:31:09.108+0000: a", "2026-12-22 15:31:10.108+0000: b"}, "\n") + "\n")
	r := Request{Lines: 10, P: Parser{Source: SourceVM}}
	if res, ls := collectBytes(data, true, r); !res.SizeStop || len(ls) != 2 {
		t.Fatalf("%+v", res)
	}
	if res, _ := collectBytes(data, false, r); res.SizeStop {
		t.Fatalf("%+v", res)
	}
	r.Since = time.Date(2026, 12, 22, 15, 31, 10, 0, time.UTC)
	if res, ls := collectBytes(data, true, r); res.SizeStop || len(ls) != 1 {
		t.Fatalf("since reached: %+v", res)
	}
}

// A symlink (even to a real log), a directory and a FIFO are refused, as are
// names outside the two constants.
func TestOpenLogRefusals(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(t.TempDir(), "auth.log")
	os.WriteFile(secret, []byte("secret\n"), 0o600)
	if err := os.Symlink(secret, filepath.Join(dir, "kern.log")); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenLog(dir, SourceKernel, false); err == nil || f != nil {
		t.Fatalf("symlink followed: %v %v", f, err)
	}
	// Rotated symlink and directory.
	os.Symlink(secret, filepath.Join(dir, "syslog.1"))
	if f, err := OpenLog(dir, SourceSystem, true); err == nil || f != nil {
		t.Fatalf("rotated symlink followed")
	}
	os.Mkdir(filepath.Join(dir, "syslog"), 0o755)
	if f, err := OpenLog(dir, SourceSystem, false); err == nil || f != nil {
		t.Fatalf("directory opened")
	}
	// Anything but the constants.
	for _, src := range []string{"auth.log", "../auth.log", "vm", "", "kern.log", "/etc/passwd"} {
		if f, err := OpenLog(dir, src, false); err == nil || f != nil {
			t.Errorf("source %q opened", src)
		}
	}
	// A missing or file-for-directory mount.
	if _, err := OpenLog(filepath.Join(dir, "nope"), SourceKernel, false); err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("missing dir: %v", err)
	}
	if _, err := OpenLog(secret, SourceKernel, false); err == nil {
		t.Fatal("a file as the directory")
	}
	// A missing current file is "not configured" (nothing to read).
	if _, err := OpenLog(t.TempDir(), SourceKernel, false); err == nil {
		t.Fatal("missing kern.log")
	}
}

// At the DST fall-back the repeated 01:xx hour is ambiguous: since must not
// drop a line that may be the later one (#137).
func TestSinceAtDSTFallBack(t *testing.T) {
	loc := ny(t)
	now := time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
	p := Parser{Source: SourceKernel, Loc: loc, Now: now}
	line := "Nov  1 01:30:00 nas kernel: x" // 05:30Z (EDT) or 06:30Z (EST)
	early, late, ok := p.bounds(line)
	if !ok || early.Format(time.RFC3339) != "2026-11-01T05:30:00Z" || late.Format(time.RFC3339) != "2026-11-01T06:30:00Z" {
		t.Fatalf("%v %v", early, late)
	}
	// Not ambiguous: one reading.
	if e, l, _ := p.bounds("Nov  1 03:30:00 nas kernel: x"); !e.Equal(l) {
		t.Fatalf("%v %v", e, l)
	}
	dir := t.TempDir()
	writeLog(t, dir, "kern.log", []string{"Nov  1 00:10:00 nas kernel: a", line, "Nov  1 03:00:00 nas kernel: c"})
	f, _ := OpenLog(dir, SourceKernel, false)
	defer f.Close()
	r := Request{Lines: 10, Since: time.Date(2026, 11, 1, 6, 0, 0, 0, time.UTC), P: p}
	if _, ls := collect([]*os.File{f}, r); len(ls) != 2 || !strings.Contains(ls[0].Text, "01:30:00") {
		t.Fatalf("the 01:30 line was dropped: %+v", ls)
	}
}

// A huge line without a newline does not grow the read's memory.
func TestHugeLineBounded(t *testing.T) {
	dir := t.TempDir()
	big := strings.Repeat("x", 5<<20)
	os.WriteFile(filepath.Join(dir, "syslog"), []byte("Dec 22 10:00:00 nas a: head\nDec 22 10:00:01 nas a: "+big+"\n"), 0o640)
	f, _ := OpenLog(dir, SourceSystem, false)
	defer f.Close()
	_, ls := collect([]*os.File{f}, rq(10, time.Time{}))
	if len(ls) != 2 || len(ls[1].Text) != MaxLineBytes || !strings.HasPrefix(ls[1].Text, "Dec 22 10:00:01") || ls[0].Text != "Dec 22 10:00:00 nas a: head" {
		t.Fatalf("%d lines, last %d bytes", len(ls), len(ls[len(ls)-1].Text))
	}
}
