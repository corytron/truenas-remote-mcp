package truenas

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"
)

// Date is a TrueNAS datetime. On the wire it is {"$date": <unix ms>}; a bare
// number (ms) and an RFC 3339 string are tolerated. The zero value is "unset".
type Date struct{ time.Time }

// UnmarshalJSON implements json.Unmarshaler.
func (d *Date) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if bytes.Equal(b, []byte("null")) {
		d.Time = time.Time{}
		return nil
	}
	var obj struct {
		Date *json.Number `json:"$date"`
	}
	if len(b) > 0 && b[0] == '{' {
		if err := json.Unmarshal(b, &obj); err != nil {
			return err
		}
		if obj.Date == nil {
			return fmt.Errorf("truenas: datetime object without $date")
		}
		return d.setMillis(*obj.Date)
	}
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return fmt.Errorf("truenas: datetime: %w", err)
		}
		d.Time = t.UTC()
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return fmt.Errorf("truenas: datetime: %w", err)
	}
	return d.setMillis(n)
}

func (d *Date) setMillis(n json.Number) error {
	f, err := n.Float64()
	if err != nil {
		return fmt.Errorf("truenas: datetime: %w", err)
	}
	if f < -62135596800000 || f > 253402300799000 { // years 1..9999
		return fmt.Errorf("truenas: datetime out of range")
	}
	d.Time = time.UnixMilli(int64(f)).UTC()
	return nil
}

// MarshalJSON writes the {"$date": ms} form.
func (d Date) MarshalJSON() ([]byte, error) {
	if d.IsZero() {
		return []byte("null"), nil
	}
	return []byte(fmt.Sprintf(`{"$date":%d}`, d.UnixMilli())), nil
}

// Alert levels, as TrueNAS names them (alert/base.py AlertLevel).
const (
	LevelInfo      = "INFO"
	LevelNotice    = "NOTICE"
	LevelWarning   = "WARNING"
	LevelError     = "ERROR"
	LevelCritical  = "CRITICAL"
	LevelAlert     = "ALERT"
	LevelEmergency = "EMERGENCY"
)

// Alert is one entry of alert.list (research §3). Args, Mail, Text and
// Formatted are untrusted text: the output layer must sanitise them.
type Alert struct {
	ID             string  `json:"id"`
	UUID           string  `json:"uuid"`
	Source         string  `json:"source"`
	Klass          string  `json:"klass"`
	Args           any     `json:"args"`
	Node           string  `json:"node"`
	Key            string  `json:"key"`
	Datetime       Date    `json:"datetime"`
	LastOccurrence Date    `json:"last_occurrence"`
	Dismissed      bool    `json:"dismissed"`
	Mail           any     `json:"mail"`
	Text           string  `json:"text"`
	Level          string  `json:"level"`
	Formatted      *string `json:"formatted"`
	OneShot        bool    `json:"one_shot"`
}

// Ident returns the identity used to track an alert across events: its id,
// falling back to its uuid.
func (a Alert) Ident() string {
	if a.ID != "" {
		return a.ID
	}
	return a.UUID
}

// App is one entry of app.query (research §2).
type App struct {
	Name                  string  `json:"name"`
	ID                    string  `json:"id"`
	State                 string  `json:"state"`
	UpgradeAvailable      bool    `json:"upgrade_available"`
	ImageUpdatesAvailable bool    `json:"image_updates_available"`
	Version               string  `json:"version"`
	HumanVersion          string  `json:"human_version"`
	LatestVersion         *string `json:"latest_version"`
	CustomApp             bool    `json:"custom_app"`
	Migrated              bool    `json:"migrated"`
}
