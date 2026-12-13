package truenas

// App updates (design §4 "Writes", D27). The API key holds APPS_WRITE, which
// TrueNAS also accepts for app.create and app.delete, so the server limits
// itself: every state-changing call goes through callWrite, and callWrite
// refuses any method not in writeMethods. A test checks that the package
// sends no other method names.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// writeMethods is the complete list of TrueNAS methods that change state
// which this server may call. Never add app.create, app.delete, app.update,
// app.stop, app.start, app.rollback or anything outside apps.
var writeMethods = map[string]bool{
	"app.upgrade":     true,
	"app.pull_images": true,
}

// ErrWriteRefused is returned by callWrite for a method not in writeMethods.
var ErrWriteRefused = errors.New("truenas: write method not allowed")

// callWrite is call for state-changing methods, restricted to writeMethods.
func (c *Client) callWrite(ctx context.Context, method string, params any, out any) error {
	if !writeMethods[method] {
		return fmt.Errorf("%w: %s", ErrWriteRefused, method)
	}
	return c.call(ctx, method, params, out)
}

// AppVersion is one entry of UpgradeSummary.AvailableVersions.
type AppVersion struct {
	Version      string `json:"version"`
	HumanVersion string `json:"human_version"`
}

// UpgradeSummary is the result of app.upgrade_summary (APPS_READ).
type UpgradeSummary struct {
	LatestVersion       string       `json:"latest_version"`
	LatestHumanVersion  string       `json:"latest_human_version"`
	UpgradeVersion      string       `json:"upgrade_version"`
	UpgradeHumanVersion string       `json:"upgrade_human_version"`
	AvailableVersions   []AppVersion `json:"available_versions_for_upgrade"`
	Changelog           *string      `json:"changelog"`
}

// UpgradeSummary runs app.upgrade_summary(app_name) with the default options
// (app_version "latest"). It changes nothing.
func (c *Client) UpgradeSummary(ctx context.Context, name string) (UpgradeSummary, error) {
	var s UpgradeSummary
	err := c.call(ctx, "app.upgrade_summary", []any{name}, &s)
	return s, err
}

// StartUpgrade starts app.upgrade(app_name, {app_version}) and returns the
// job id. An empty version leaves the middleware default ("latest"); the
// other options (values {}, snapshot_hostpaths false) keep their defaults.
func (c *Client) StartUpgrade(ctx context.Context, name, version string) (int64, error) {
	params := []any{name}
	if version != "" {
		params = append(params, map[string]any{"app_version": version})
	}
	var id int64
	err := c.callWrite(ctx, "app.upgrade", params, &id)
	return id, err
}

// StartPullImages starts app.pull_images(app_name, {redeploy: true}) and
// returns the job id.
func (c *Client) StartPullImages(ctx context.Context, name string) (int64, error) {
	var id int64
	err := c.callWrite(ctx, "app.pull_images", []any{name, map[string]any{"redeploy": true}}, &id)
	return id, err
}

// Job is the part of a core.get_jobs entry the server uses.
type Job struct {
	ID          int64             `json:"id"`
	Method      string            `json:"method"`
	Arguments   []json.RawMessage `json:"arguments"`
	State       string            `json:"state"` // WAITING, RUNNING, SUCCESS, FAILED, ABORTED
	Error       *string           `json:"error"`
	TimeStarted *Date             `json:"time_started"`
}

// Done reports whether the job reached a final state.
func (j Job) Done() bool { return j.State == "SUCCESS" || j.State == "FAILED" || j.State == "ABORTED" }

// NotSent reports whether err from StartUpgrade or StartPullImages proves
// the request never reached TrueNAS (no connection at call time) or was
// answered with an error. Any other error is ambiguous: the job may have
// started, so look it up with FindJob.
func NotSent(err error) bool {
	var rpc *RPCError
	return err == ErrNotConnected || errors.Is(err, ErrWriteRefused) || errors.As(err, &rpc)
}

// missingPolls is how many polls in a row may find no job before WaitJob
// and FindJob give up.
const missingPolls = 3

// jobNotFound is the error text of a job that never appeared.
const jobNotFound = "job not found"

// WaitJob polls core.get_jobs for job id every poll until it finishes or ctx
// ends (then it returns the last state seen and ctx.Err()). A failed poll
// (link down, reconnecting) is logged and retried: the job runs on in the
// middleware. A job missing from missingPolls answers in a row is reported
// as FAILED "job not found". Each poll runs without ctx's deadline (bounded
// by the request timeout): a deadline that fires mid-write would close the
// shared connection.
func (c *Client) WaitJob(ctx context.Context, id int64, poll time.Duration) (Job, error) {
	return c.pollJob(ctx, poll, []any{[]any{"id", "=", id}}, Job{ID: id, State: "RUNNING"},
		func(j Job) bool { return j.ID == id })
}

// FindJob finds the newest job of method for app name started at or after
// since (a start whose answer was lost), then waits for it like WaitJob.
func (c *Client) FindJob(ctx context.Context, method, name string, since time.Time, poll time.Duration) (Job, error) {
	arg, _ := json.Marshal(name)
	return c.pollJob(ctx, poll, []any{[]any{"method", "=", method}}, Job{State: "RUNNING"}, func(j Job) bool {
		return len(j.Arguments) > 0 && string(j.Arguments[0]) == string(arg) &&
			j.TimeStarted != nil && !j.TimeStarted.Before(since.Add(-time.Second))
	})
}

// pollJob polls core.get_jobs(filters) for the newest job match accepts.
func (c *Client) pollJob(ctx context.Context, poll time.Duration, filters []any, last Job, match func(Job) bool) (Job, error) {
	t := time.NewTicker(poll)
	defer t.Stop()
	pctx := context.WithoutCancel(ctx)
	missing := 0
	for {
		var jobs []Job
		if err := c.call(pctx, "core.get_jobs", []any{filters}, &jobs); err != nil {
			c.log.Warn("core.get_jobs failed while waiting for an app update", "err", err)
		} else {
			var found *Job
			for i := range jobs {
				if match(jobs[i]) && (found == nil || jobs[i].ID > found.ID) {
					found = &jobs[i]
				}
			}
			if found == nil {
				if missing++; missing >= missingPolls {
					msg := jobNotFound
					last.State, last.Error = "FAILED", &msg
					return last, nil
				}
			} else {
				missing, last = 0, *found
				if last.Done() {
					return last, nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return last, ctx.Err()
		case <-t.C:
		}
	}
}
