package truenas

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Health reads (design §4, D30). Every query that has a select lists its
// fields, so nothing outside it leaves the NAS. Never called, whatever roles
// the key holds: app.config, system.info, boot.get_state, mail.send.

// ErrNotAuthorized marks a middleware refusal ([EACCES] / "Not authorized"):
// the key lacks the role the method needs. Use errors.As with
// *NotAuthorizedError for the method name.
var ErrNotAuthorized = errors.New("truenas: not authorized")

// NotAuthorizedError is the refusal of one method.
type NotAuthorizedError struct {
	Method string
	Cause  *RPCError
}

func (e *NotAuthorizedError) Error() string { return "truenas: " + e.Method + ": not authorized" }

// Is makes errors.Is(err, ErrNotAuthorized) true.
func (e *NotAuthorizedError) Is(target error) bool { return target == ErrNotAuthorized }

// Unwrap exposes the underlying RPC error.
func (e *NotAuthorizedError) Unwrap() error {
	if e.Cause == nil {
		return nil
	}
	return e.Cause
}

// mapAuthz turns an EACCES / Not authorized RPC error into a
// *NotAuthorizedError naming the method.
func mapAuthz(method string, err error) error {
	var re *RPCError
	if !errors.As(err, &re) {
		return err
	}
	var d struct {
		Errname string `json:"errname"`
	}
	if len(re.Data) > 0 {
		_ = json.Unmarshal(re.Data, &d)
	}
	if d.Errname == "EACCES" || strings.Contains(re.Message, "Not authorized") {
		return &NotAuthorizedError{Method: method, Cause: re}
	}
	return err
}

// Stats are a device's error counters.
type Stats struct {
	ReadErrors     int64 `json:"read_errors"`
	WriteErrors    int64 `json:"write_errors"`
	ChecksumErrors int64 `json:"checksum_errors"`
}

// VDev is a node of a pool topology; leaves (no children) are the devices.
type VDev struct {
	Name     string  `json:"name"`
	Status   string  `json:"status"`
	Disk     *string `json:"disk"`
	Stats    *Stats  `json:"stats"`
	Children []VDev  `json:"children"`
}

// Scan is a pool's last scrub or resilver.
type Scan struct {
	Function   string  `json:"function"`
	State      string  `json:"state"`
	StartTime  Date    `json:"start_time"`
	EndTime    Date    `json:"end_time"`
	Percentage float64 `json:"percentage"`
	Errors     int64   `json:"errors"`
}

// FlexFloat decodes a number or a numeric string ("40"); null and junk are
// "unset".
type FlexFloat struct {
	V   float64
	Set bool
}

// UnmarshalJSON implements json.Unmarshaler.
func (f *FlexFloat) UnmarshalJSON(b []byte) error {
	s := strings.Trim(strings.TrimSpace(string(b)), `"`)
	if v, err := strconv.ParseFloat(s, 64); err == nil {
		f.V, f.Set = v, true
	}
	return nil
}

// Pool is one entry of pool.query.
type Pool struct {
	Name          string            `json:"name"`
	Status        string            `json:"status"`
	Healthy       bool              `json:"healthy"`
	StatusCode    string            `json:"status_code"`
	StatusDetail  *string           `json:"status_detail"`
	Size          int64             `json:"size"`
	Allocated     int64             `json:"allocated"`
	Free          int64             `json:"free"`
	Fragmentation FlexFloat         `json:"fragmentation"`
	Scan          *Scan             `json:"scan"`
	Topology      map[string][]VDev `json:"topology"`
}

// Cron is a TrueNAS schedule.
type Cron struct {
	Minute string `json:"minute"`
	Hour   string `json:"hour"`
	Dom    string `json:"dom"`
	Month  string `json:"month"`
	Dow    string `json:"dow"`
}

// String is the cron form "m h dom mon dow".
func (c Cron) String() string {
	return strings.Join([]string{c.Minute, c.Hour, c.Dom, c.Month, c.Dow}, " ")
}

// PoolScrub is one entry of pool.scrub.query.
type PoolScrub struct {
	PoolName  string `json:"pool_name"`
	Enabled   bool   `json:"enabled"`
	Threshold int    `json:"threshold"`
	Schedule  Cron   `json:"schedule"`
}

// Disk is one entry of disk.query.
type Disk struct {
	Name         string  `json:"name"`
	Model        string  `json:"model"`
	Size         int64   `json:"size"`
	Type         string  `json:"type"`
	RotationRate *int    `json:"rotationrate"`
	Pool         *string `json:"pool"`
}

// SnapshotTaskState is a task's last-run state.
type SnapshotTaskState struct {
	State    string `json:"state"`
	Datetime Date   `json:"datetime"`
	Error    string `json:"error"`
}

// SnapshotTask is one entry of pool.snapshottask.query.
type SnapshotTask struct {
	ID            int                `json:"id"`
	Dataset       string             `json:"dataset"`
	Recursive     bool               `json:"recursive"`
	Enabled       bool               `json:"enabled"`
	LifetimeValue int                `json:"lifetime_value"`
	LifetimeUnit  string             `json:"lifetime_unit"`
	NamingSchema  string             `json:"naming_schema"`
	Schedule      Cron               `json:"schedule"`
	State         *SnapshotTaskState `json:"state"`
}

// UpdateStatus is update.status.
type UpdateStatus struct {
	Code   string `json:"code"`
	Status *struct {
		CurrentVersion *struct {
			Train string `json:"train"`
		} `json:"current_version"`
		NewVersion *struct {
			Version string `json:"version"`
		} `json:"new_version"`
	} `json:"status"`
	Error json.RawMessage `json:"error"`
}

// ErrorReason is error.reason, tolerating a bare string.
func (u UpdateStatus) ErrorReason() string {
	if len(u.Error) == 0 || string(u.Error) == "null" {
		return ""
	}
	var o struct {
		Reason string `json:"reason"`
	}
	if json.Unmarshal(u.Error, &o) == nil {
		return o.Reason
	}
	var s string
	if json.Unmarshal(u.Error, &s) == nil {
		return s
	}
	return ""
}

// UpdateConfig is the part of update.config the server uses.
type UpdateConfig struct {
	Autocheck bool `json:"autocheck"`
}

// RebootReason is one reason a reboot is required.
type RebootReason struct {
	Code   string `json:"code"`
	Reason string `json:"reason"`
}

// RebootInfo is system.reboot.info.
type RebootInfo struct {
	Reasons []RebootReason `json:"reboot_required_reasons"`
}

// Certificate is one entry of certificate.query.
type Certificate struct {
	Name    string `json:"name"`
	Common  string `json:"common"`
	Until   string `json:"until"`
	Expired bool   `json:"expired"`
}

// RetryWait is how often a read waits for the reconnect to be up.
var RetryWait = 50 * time.Millisecond

// query is a read: when the link drops under it (ErrLinkDropped; not an
// error reply, not a refusal, not "not connected" before sending) it waits
// for the reconnect and asks once more, inside ctx (D35). Writes never use it.
func (c *Client) query(ctx context.Context, method string, params any, out any) error {
	err := c.call(ctx, method, params, out)
	if errors.Is(err, ErrLinkDropped) && c.waitConnected(ctx) {
		err = c.call(ctx, method, params, out)
	}
	if err != nil {
		return mapAuthz(method, err)
	}
	return nil
}

// waitConnected waits until RPC is usable again; false when ctx ends first.
func (c *Client) waitConnected(ctx context.Context) bool {
	for {
		c.mu.Lock()
		up := c.conn != nil
		c.mu.Unlock()
		if up {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(RetryWait):
		}
	}
}

func sel(fields ...string) []any {
	return []any{[]any{}, map[string]any{"select": fields}}
}

// Pools runs pool.query.
func (c *Client) Pools(ctx context.Context) (out []Pool, err error) {
	err = c.query(ctx, "pool.query", sel("name", "status", "healthy", "status_code", "status_detail",
		"size", "allocated", "free", "fragmentation", "scan", "topology"), &out)
	return
}

// PoolScrubs runs pool.scrub.query.
func (c *Client) PoolScrubs(ctx context.Context) (out []PoolScrub, err error) {
	err = c.query(ctx, "pool.scrub.query", sel("pool_name", "enabled", "threshold", "schedule"), &out)
	return
}

// Disks runs disk.query.
func (c *Client) Disks(ctx context.Context) (out []Disk, err error) {
	// pool is filled only when asked for with extra.pools (TrueNAS 25.10, #84).
	q := sel("name", "model", "size", "type", "rotationrate", "pool")
	q[1].(map[string]any)["extra"] = map[string]any{"pools": true}
	err = c.query(ctx, "disk.query", q, &out)
	return
}

// DiskTemperatures runs disk.temperatures: disk name to °C (nil when unknown).
func (c *Client) DiskTemperatures(ctx context.Context) (out map[string]*float64, err error) {
	err = c.query(ctx, "disk.temperatures", []any{}, &out)
	return
}

// SnapshotTasks runs pool.snapshottask.query.
func (c *Client) SnapshotTasks(ctx context.Context) (out []SnapshotTask, err error) {
	err = c.query(ctx, "pool.snapshottask.query", sel("id", "dataset", "recursive", "enabled",
		"lifetime_value", "lifetime_unit", "naming_schema", "schedule", "state"), &out)
	return
}

// UpdateStatus runs update.status.
func (c *Client) UpdateStatus(ctx context.Context) (out UpdateStatus, err error) {
	err = c.query(ctx, "update.status", []any{}, &out)
	return
}

// UpdateConfig runs update.config (only autocheck is used).
func (c *Client) UpdateConfig(ctx context.Context) (out UpdateConfig, err error) {
	err = c.query(ctx, "update.config", []any{}, &out)
	return
}

// RebootInfo runs system.reboot.info.
func (c *Client) RebootInfo(ctx context.Context) (out RebootInfo, err error) {
	err = c.query(ctx, "system.reboot.info", []any{}, &out)
	return
}

// Version runs system.version.
func (c *Client) Version(ctx context.Context) (out string, err error) {
	err = c.query(ctx, "system.version", []any{}, &out)
	return
}

// Certificates runs certificate.query.
func (c *Client) Certificates(ctx context.Context) (out []Certificate, err error) {
	err = c.query(ctx, "certificate.query", sel("id", "name", "common", "san", "until", "expired", "cert_type"), &out)
	return
}
