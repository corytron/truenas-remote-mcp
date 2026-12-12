package mcp

import "strings"

// Level is one row of the alert level table (design §5, D7).
type Level struct {
	Rank    int
	Name    string
	Meaning string
}

// Levels is the scale TrueNAS uses, lowest to highest.
var Levels = []Level{
	{1, "INFO", "Informational; no action needed"},
	{2, "NOTICE", "Worth knowing; no immediate action"},
	{3, "WARNING", "Something needs attention soon"},
	{4, "ERROR", "Something failed; action needed"},
	{5, "CRITICAL", "A failure in progress that needs prompt attention (e.g. a degraded pool)"},
	{6, "ALERT", "Serious; act immediately"},
	{7, "EMERGENCY", "The system is unusable or data is at risk now"},
}

// unknownMeaning is given to a level TrueNAS adds that this server does not know.
const unknownMeaning = "Unknown level: not on the TrueNAS scale this server knows; look at the alert text and judge it yourself"

// LevelInfo returns rank and meaning for a TrueNAS level name; rank 0 for an
// unknown one.
func LevelInfo(name string) (rank int, meaning string) {
	for _, l := range Levels {
		if strings.EqualFold(l.Name, name) {
			return l.Rank, l.Meaning
		}
	}
	return 0, unknownMeaning
}

// levelTable renders the scale for tool descriptions.
func levelTable() string {
	var b strings.Builder
	for _, l := range Levels {
		b.WriteString("  ")
		b.WriteByte(byte('0' + l.Rank))
		b.WriteString(" ")
		b.WriteString(l.Name)
		b.WriteString(": ")
		b.WriteString(l.Meaning)
		b.WriteString("\n")
	}
	return b.String()
}
