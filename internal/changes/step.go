// Package changes is the server-side change tracker (design §6): last-seen
// alert and app-update sets plus an append-only journal, behind signed
// cursors.
//
// The core is Step, a pure deterministic function. All I/O (bbolt, clock,
// the TrueNAS client) lives outside it, so a GPU Monte Carlo port can mirror
// Step exactly and replay the fixtures in testdata/.
package changes

import (
	"slices"
	"strings"
)

// Change kinds (design §6). api_key_expiring is a stub: Step never emits it
// yet; the hook is the constant plus the journal, which accepts any Kind.
const (
	AlertNew          = "alert_new"
	AlertCleared      = "alert_cleared"
	AlertLevelChanged = "alert_level_changed"
	UpdateNew         = "update_new"
	UpdateResolved    = "update_resolved"
	APIKeyExpiring    = "api_key_expiring" // not produced by Step yet
	NASUnreachable    = "nas_unreachable"
	NASReachable      = "nas_reachable"
)

// KlassAppUpdate is TrueNAS's combined alert; per-app update_new entries
// replace it (D5), so Step ignores it.
const KlassAppUpdate = "AppUpdate"

// Alert is one alert as the tracker sees it.
type Alert struct {
	ID        string `json:"id"` // uuid, falling back to id
	Level     string `json:"level"`
	Klass     string `json:"klass"`
	Dismissed bool   `json:"dismissed,omitempty"`
}

// Update is one pending app update: Name + Kind + Version identify it.
type Update struct {
	Name    string `json:"name"`
	Kind    string `json:"update_kind"`
	Version string `json:"version"`
}

// Key is the identity of an update inside State.Updates.
func (u Update) Key() string { return u.Name + "\x1f" + u.Kind + "\x1f" + u.Version }

// Input is one observation of the NAS. Step's inputs are exactly
// (State, Input); nothing else (no clock, no randomness) reaches it.
//
//   - At: unix seconds, copied onto every entry produced.
//   - Live: the client's State.Live(). When false, Alerts and Updates are
//     ignored (they are stale) and only reachability is tracked.
//   - Alerts: the full alert list. Dismissed alerts and klass "AppUpdate" are
//     treated as absent. Duplicate IDs: the last one wins.
//   - UpdatesOK: Updates is a fresh app.query result. When false (query
//     failed) the update set is left untouched.
//   - Updates: every pending update.
type Input struct {
	At        int64    `json:"at"`
	Live      bool     `json:"live"`
	Alerts    []Alert  `json:"alerts,omitempty"`
	UpdatesOK bool     `json:"updates_ok,omitempty"`
	Updates   []Update `json:"updates,omitempty"`
}

// Entry is one journal record. Seq is strictly increasing and gap-free.
// Alert kinds set ID (and Level, PrevLevel for alert_level_changed);
// update kinds set Name, UpdateKind, Version.
type Entry struct {
	Seq        uint64 `json:"seq"`
	At         int64  `json:"at"`
	Kind       string `json:"kind"`
	ID         string `json:"id,omitempty"`
	Level      string `json:"level,omitempty"`
	PrevLevel  string `json:"prev_level,omitempty"`
	Name       string `json:"name,omitempty"`
	UpdateKind string `json:"update_kind,omitempty"`
	Version    string `json:"version,omitempty"`
}

// State is everything Step remembers. The zero value is a fresh tracker:
// reachable, nothing learned. Seq is the last journal sequence issued.
type State struct {
	Seq         uint64            `json:"seq"`
	Unreachable bool              `json:"unreachable,omitempty"`
	AlertsInit  bool              `json:"alerts_init,omitempty"`
	UpdatesInit bool              `json:"updates_init,omitempty"`
	Alerts      map[string]string `json:"alerts,omitempty"`  // alert id -> level
	Updates     map[string]Update `json:"updates,omitempty"` // Update.Key() -> update
}

// Clone deep-copies s.
func (s State) Clone() State {
	c := s
	c.Alerts = make(map[string]string, len(s.Alerts))
	for k, v := range s.Alerts {
		c.Alerts[k] = v
	}
	c.Updates = make(map[string]Update, len(s.Updates))
	for k, v := range s.Updates {
		c.Updates[k] = v
	}
	return c
}

// Equal reports whether two states are identical (nil and empty maps match).
func (s State) Equal(o State) bool {
	if s.Seq != o.Seq || s.Unreachable != o.Unreachable || s.AlertsInit != o.AlertsInit ||
		s.UpdatesInit != o.UpdatesInit || len(s.Alerts) != len(o.Alerts) || len(s.Updates) != len(o.Updates) {
		return false
	}
	for k, v := range s.Alerts {
		if w, ok := o.Alerts[k]; !ok || w != v {
			return false
		}
	}
	for k, v := range s.Updates {
		if w, ok := o.Updates[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// Step is the pure core: (state, input) -> (state', entries). It never
// mutates its arguments.
//
// Rules, in order:
//  1. Live false: if reachable, flip to unreachable and emit nas_unreachable.
//     Nothing else changes.
//  2. Live true: if unreachable, flip back and emit nas_reachable.
//  3. Alerts, as a map id -> level over alerts that are neither dismissed nor
//     klass AppUpdate. The first Live input only learns the set (no entries).
//     After that, ids in sorted order: new -> alert_new{Level}; gone (cleared,
//     dismissed or filtered) -> alert_cleared{Level = last level};
//     level differs -> alert_level_changed{Level, PrevLevel}.
//  4. Updates, when UpdatesOK, keyed by Update.Key(): the first such input
//     only learns the set; after that keys in sorted order: new ->
//     update_new, gone -> update_resolved.
//
// Entries come out in that order (reachability, alerts, updates), each with
// Seq = previous Seq + 1 and At = in.At. Sorting is bytewise on the string.
func Step(s State, in Input) (State, []Entry) {
	n := s.Clone()
	var out []Entry
	emit := func(e Entry) {
		n.Seq++
		e.Seq, e.At = n.Seq, in.At
		out = append(out, e)
	}
	if !in.Live {
		if !n.Unreachable {
			n.Unreachable = true
			emit(Entry{Kind: NASUnreachable})
		}
		return n, out
	}
	if n.Unreachable {
		n.Unreachable = false
		emit(Entry{Kind: NASReachable})
	}

	cur := make(map[string]string, len(in.Alerts))
	for _, a := range in.Alerts {
		if a.Dismissed || a.Klass == KlassAppUpdate || a.ID == "" {
			delete(cur, a.ID)
			continue
		}
		cur[a.ID] = a.Level
	}
	if !n.AlertsInit {
		n.AlertsInit = true
		n.Alerts = cur
	} else {
		for _, id := range sortedUnion(n.Alerts, cur) {
			old, was := n.Alerts[id]
			lvl, is := cur[id]
			switch {
			case is && !was:
				emit(Entry{Kind: AlertNew, ID: id, Level: lvl})
			case was && !is:
				emit(Entry{Kind: AlertCleared, ID: id, Level: old})
			case is && was && old != lvl:
				emit(Entry{Kind: AlertLevelChanged, ID: id, Level: lvl, PrevLevel: old})
			}
		}
		n.Alerts = cur
	}

	if in.UpdatesOK {
		ucur := make(map[string]Update, len(in.Updates))
		for _, u := range in.Updates {
			ucur[u.Key()] = u
		}
		if !n.UpdatesInit {
			n.UpdatesInit = true
		} else {
			for _, k := range sortedUnion(n.Updates, ucur) {
				old, was := n.Updates[k]
				_, is := ucur[k]
				switch {
				case is && !was:
					u := ucur[k]
					emit(Entry{Kind: UpdateNew, Name: u.Name, UpdateKind: u.Kind, Version: u.Version})
				case was && !is:
					emit(Entry{Kind: UpdateResolved, Name: old.Name, UpdateKind: old.Kind, Version: old.Version})
				}
			}
		}
		n.Updates = ucur
	}
	return n, out
}

func sortedUnion[A, B any](a map[string]A, b map[string]B) []string {
	keys := make([]string, 0, len(a)+len(b))
	for k := range a {
		keys = append(keys, k)
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, strings.Compare)
	return keys
}
