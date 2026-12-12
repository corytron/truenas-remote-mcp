package mcp

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxFieldBytes caps every text field taken from TrueNAS (design §5, D17).
const MaxFieldBytes = 1024

var (
	reComment = regexp.MustCompile(`(?s)<!--.*?(-->|$)`)
	reScript  = regexp.MustCompile(`(?is)<(script|style)\b.*?(</(script|style)\s*>|$)`)
	reTag     = regexp.MustCompile(`(?s)</?[a-zA-Z!?][^>]*(>|$)`)
	reSpace   = regexp.MustCompile(`\s+`)
)

// Sanitize makes text from other software safe to hand to a model: HTML
// comments, script and style blocks and tags are stripped, entities for the
// angle brackets are not decoded, control and format characters are removed,
// whitespace runs collapse to one space, and the result is cut at
// MaxFieldBytes on a rune boundary (with an ellipsis marker).
func Sanitize(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t' || r == '\r':
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == ' ', r == ' ':
			return -1
		}
		return r
	}, s)
	// Strip until stable: removing one tag can join the pieces around it
	// into a new one ("<<b>b>").
	for {
		t := reTag.ReplaceAllString(reScript.ReplaceAllString(reComment.ReplaceAllString(s, ""), ""), "")
		if t == s {
			break
		}
		s = t
	}
	s = strings.TrimSpace(reSpace.ReplaceAllString(s, " "))
	if len(s) > MaxFieldBytes {
		cut := MaxFieldBytes - len("…")
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "…"
	}
	return s
}
