// Package hostlog reads the NAS's own logs for get_system_logs (design §5,
// D36): the kernel and system logs from a read-only mount of /var/log, and a
// VM's QEMU log from bytes the caller fetched. It reads backwards from the end
// and stops early, never opens anything but the two constant base names (and
// their .1 rotation), never follows a symlink, and never reads a file that is
// not a regular file.
package hostlog

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // the image has no zoneinfo to rely on
)

// Sources of the host mount. The base names are constants: nothing else in the
// directory can be named (auth.log, audit/ and middlewared.log stay out).
const (
	SourceKernel = "kernel"
	SourceSystem = "system"
	SourceVM     = "vm"
)

var baseNames = map[string]string{SourceKernel: "kern.log", SourceSystem: "syslog"}

// Limits.
const (
	MaxScanBytes = 64 << 20 // most bytes one read looks at
	MaxLineBytes = 16 << 10 // most of a line kept
	chunk        = 64 << 10
)

// ErrNotConfigured: the directory is missing or cannot be read (not mounted,
// or the group that owns the logs is not added).
var ErrNotConfigured = errors.New("hostlog: host log directory not available")

// Line is one log line with its parsed time (zero when it has none).
type Line struct {
	Text string
	Time time.Time // UTC
}

// Result is what a read found, oldest line first.
type Result struct {
	Lines   []Line
	Scanned int
	// SizeStop: the read stopped at the byte cap (or the data ran out of
	// history that was kept) before it reached since or the line limit.
	SizeStop bool
}

// Parser turns the time part of a line into a UTC time. Now is the clock used
// to pick the year of a syslog line.
type Parser struct {
	Source string
	Loc    *time.Location
	Now    time.Time
}

var (
	syslogRE = regexp.MustCompile(`^([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})\b`)
	qemuRE   = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d+)?)(Z|[+-]\d{4})?[: ]`)
)

// Time parses the leading timestamp of line. Syslog lines have no year: it is
// the one that puts the line in the past (at Now), in the NAS's zone. QEMU
// lines are UTC.
func (p Parser) Time(line string) (time.Time, bool) {
	if p.Source == SourceVM {
		return parseQEMU(line)
	}
	if m := syslogRE.FindStringSubmatch(line); m != nil {
		mon, ok := months[m[1]]
		if !ok {
			return time.Time{}, false
		}
		d, _ := strconv.Atoi(m[2])
		h, _ := strconv.Atoi(m[3])
		mi, _ := strconv.Atoi(m[4])
		s, _ := strconv.Atoi(m[5])
		loc := p.Loc
		if loc == nil {
			loc = time.UTC
		}
		now := p.Now.In(loc)
		t := time.Date(now.Year(), mon, d, h, mi, s, 0, loc)
		if t.Month() != mon { // 31 Feb and the like
			return time.Time{}, false
		}
		if t.After(now.Add(time.Hour)) { // a line from last year (an hour of slack for clock skew)
			t = time.Date(now.Year()-1, mon, d, h, mi, s, 0, loc)
		}
		return t.UTC(), true
	}
	return parseQEMU(line) // some systems log RFC 3339 here
}

var months = map[string]time.Month{"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
	"Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}

// parseQEMU reads "2026-12-22 15:31:09.108+0000:" and
// "2026-12-20T16:32:17.101546Z ..." (UTC unless an offset is given).
func parseQEMU(line string) (time.Time, bool) {
	m := qemuRE.FindStringSubmatch(line)
	if m == nil {
		return time.Time{}, false
	}
	zone := m[3]
	switch {
	case zone == "" || zone == "Z":
		zone = "+0000"
	}
	t, err := time.Parse("2006-01-02 15:04:05.999999999-0700", m[1]+" "+m[2]+zone)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// Location resolves the NAS timezone: tz (the TZ setting) when set, else name
// (from system.general.config).
func Location(tz, name string) (*time.Location, error) {
	for _, n := range []string{tz, name} {
		if n == "" {
			continue
		}
		loc, err := time.LoadLocation(n)
		if err != nil {
			return nil, fmt.Errorf("hostlog: unknown timezone %q", n)
		}
		return loc, nil
	}
	return nil, errors.New("hostlog: no timezone")
}

// OpenLog opens the log of source (kernel or system) in dir; rotated opens
// the .1 file. A symlink, a directory or any other non-regular file is
// refused. A missing file is (nil, nil) for a rotated log. Callers close it.
func OpenLog(dir, source string, rotated bool) (*os.File, error) {
	base, ok := baseNames[source]
	if !ok {
		return nil, fmt.Errorf("hostlog: no such source %q", source)
	}
	if rotated {
		base += ".1"
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return nil, ErrNotConfigured
	}
	f, err := os.OpenFile(dir+"/"+base, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		switch {
		case errors.Is(err, os.ErrNotExist) && rotated:
			return nil, nil
		case errors.Is(err, os.ErrNotExist), errors.Is(err, os.ErrPermission):
			return nil, ErrNotConfigured
		}
		return nil, fmt.Errorf("hostlog: %s is not a readable log", base) // ELOOP for a symlink
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("hostlog: %s is not a regular file", base)
	}
	return f, nil
}

// Request is one read: up to Lines lines scanned from the end, stopping at a
// line older than Since (when set) or after MaxScanBytes.
type Request struct {
	Lines int
	Since time.Time
	P     Parser
}

// ReadFiles reads the log files newest first (current, then rotated) until
// the request is satisfied.
func ReadFiles(files []io.ReaderAt, sizes []int64, rq Request) (Result, error) {
	var all []Line
	scannedBytes := int64(0)
	res := Result{}
	for i, f := range files {
		if f == nil {
			continue
		}
		part, done, err := tail(f, sizes[i], rq, rq.Lines-res.Scanned, MaxScanBytes-scannedBytes)
		if err != nil {
			return Result{}, err
		}
		res.Scanned += len(part.lines)
		scannedBytes += part.bytes
		all = append(part.lines, all...) // part is older than what is held
		if part.stopped || res.Scanned >= rq.Lines {
			break
		}
		if done == sizeStop {
			res.SizeStop = true
			break
		}
	}
	res.Lines = all
	return res, nil
}

// ReadBytes reads data (a VM log fetched whole). cut says older bytes were
// dropped before it reached here, so reaching its start is a size stop.
func ReadBytes(data []byte, cut bool, rq Request) Result {
	part, _, _ := tail(bytes.NewReader(data), int64(len(data)), rq, rq.Lines, MaxScanBytes)
	return Result{Lines: part.lines, Scanned: len(part.lines),
		SizeStop: cut && !part.stopped && len(part.lines) < rq.Lines}
}

const (
	finished = iota
	sizeStop
)

type tailPart struct {
	lines   []Line // oldest first
	bytes   int64
	stopped bool // a line older than Since was reached
}

// tail reads r from its end: at most maxLines lines and maxBytes bytes.
func tail(r io.ReaderAt, size int64, rq Request, maxLines int, maxBytes int64) (tailPart, int, error) {
	var out tailPart
	if maxLines <= 0 {
		return out, finished, nil
	}
	pos := size
	var carry []byte // the start of the line whose beginning is still unread
	var rev []Line   // newest first
	add := func(b []byte) bool {
		line := string(b)
		if len(line) > MaxLineBytes {
			line = line[:MaxLineBytes]
		}
		line = strings.TrimSuffix(line, "\r")
		t, ok := rq.P.Time(line)
		if ok && !rq.Since.IsZero() && t.Before(rq.Since) {
			out.stopped = true
			return false
		}
		rev = append(rev, Line{Text: line, Time: t})
		return len(rev) < maxLines
	}
	reason := finished
	for pos > 0 {
		if out.bytes >= maxBytes {
			reason = sizeStop
			break
		}
		n := int64(chunk)
		if n > pos {
			n = pos
		}
		buf := make([]byte, n)
		if _, err := r.ReadAt(buf, pos-n); err != nil && err != io.EOF {
			return tailPart{}, 0, err
		}
		pos -= n
		out.bytes += n
		buf = append(buf, carry...)
		carry = nil
		parts := bytes.Split(buf, []byte("\n"))
		start := 0
		if pos > 0 { // the first part may be the end of a longer line
			carry, start = parts[0], 1
		}
		for i := len(parts) - 1; i >= start; i-- {
			if i == len(parts)-1 && len(parts[i]) == 0 { // the final newline
				continue
			}
			if !add(parts[i]) {
				pos = 0
				carry = nil
				break
			}
		}
		if len(rev) >= maxLines || out.stopped {
			break
		}
	}
	if pos == 0 && len(carry) > 0 && !out.stopped && len(rev) < maxLines {
		add(carry)
	}
	for i := len(rev) - 1; i >= 0; i-- {
		out.lines = append(out.lines, rev[i])
	}
	return out, reason, nil
}

// ReadOpen reads open log files, newest first (a nil entry is skipped).
func ReadOpen(files []*os.File, rq Request) (Result, error) {
	rs := make([]io.ReaderAt, len(files))
	sizes := make([]int64, len(files))
	for i, f := range files {
		if f == nil {
			continue
		}
		st, err := f.Stat()
		if err != nil {
			return Result{}, err
		}
		rs[i], sizes[i] = f, st.Size()
	}
	return ReadFiles(rs, sizes, rq)
}
