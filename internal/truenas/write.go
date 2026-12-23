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
// which this server may call: app.upgrade and app.pull_images for update_app
// (D27), app.start, app.stop and app.redeploy for control_app (D32). Never
// add app.create, app.delete, app.update, app.rollback or anything outside
// apps.
var writeMethods = map[string]bool{
	"app.upgrade":     true,
	"app.pull_images": true,
	"app.start":       true,
	"app.stop":        true,
	"app.redeploy":    true,

	// VM management (D37): control_vm and the manage tools, all covered by
	// VM_DEVICE_WRITE. vm.stop, vm.restart and vm.device.convert are jobs.
	"vm.start":          true,
	"vm.stop":           true,
	"vm.restart":        true,
	"vm.poweroff":       true,
	"vm.suspend":        true,
	"vm.resume":         true,
	"vm.create":         true,
	"vm.update":         true,
	"vm.clone":          true,
	"vm.delete":         true,
	"vm.device.create":  true,
	"vm.device.update":  true,
	"vm.device.delete":  true,
	"vm.device.convert": true,
}

// controlMethods maps a control_app action to its job method.
var controlMethods = map[string]string{
	"start":    "app.start",
	"stop":     "app.stop",
	"redeploy": "app.redeploy",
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

// StartControl starts app.start, app.stop or app.redeploy (action "start",
// "stop" or "redeploy") with the app name as the only argument, and returns
// the job id. Any other action is refused without a call.
func (c *Client) StartControl(ctx context.Context, action, name string) (int64, error) {
	var id int64
	var err error
	switch action {
	case "start":
		err = c.callWrite(ctx, "app.start", []any{name}, &id)
	case "stop":
		err = c.callWrite(ctx, "app.stop", []any{name}, &id)
	case "redeploy":
		err = c.callWrite(ctx, "app.redeploy", []any{name}, &id)
	default:
		err = fmt.Errorf("%w: control action %q", ErrWriteRefused, action)
	}
	return id, err
}

// FindControlJob is FindJob for the job of a control action (a start whose
// answer was lost).
func (c *Client) FindControlJob(ctx context.Context, action, name string, since time.Time, poll time.Duration) (Job, error) {
	m, ok := controlMethods[action]
	if !ok {
		return Job{}, fmt.Errorf("%w: control action %q", ErrWriteRefused, action)
	}
	return c.FindJob(ctx, m, name, since, poll)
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

// NotSent reports whether err from StartUpgrade, StartPullImages or StartControl proves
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

// WaitJob waits for job id to finish: a pushed final-state event from the
// standing core.get_jobs subscription ends it at once (D34), and it polls
// core.get_jobs every poll as the fallback, until it finishes or ctx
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
	return c.FindJobBy(ctx, method, name, since, poll)
}

// FindJobBy is FindJob for a job whose first argument is arg (an app name,
// or a VM id).
func (c *Client) FindJobBy(ctx context.Context, method string, arg0 any, since time.Time, poll time.Duration) (Job, error) {
	arg, _ := json.Marshal(arg0)
	return c.pollJob(ctx, poll, []any{[]any{"method", "=", method}}, Job{State: "RUNNING"}, func(j Job) bool {
		// The method is checked here too: pushed and cached jobs are not
		// filtered by the poll's method filter.
		return j.Method == method && len(j.Arguments) > 0 && string(j.Arguments[0]) == string(arg) &&
			j.TimeStarted != nil && !j.TimeStarted.Before(since.Add(-time.Second))
	})
}

// pollJob waits for the newest job match accepts: a pushed final job (the
// waiter is registered before the first poll, and a final job that arrived
// just before is seen too) or a poll of core.get_jobs(filters), every poll.
func (c *Client) pollJob(ctx context.Context, poll time.Duration, filters []any, last Job, match func(Job) bool) (Job, error) {
	pushed, unregister := c.jobs.register(match)
	defer unregister()
	t := time.NewTicker(poll)
	defer t.Stop()
	pctx := context.WithoutCancel(ctx)
	missing := 0
	for {
		select {
		case j := <-pushed:
			return j, nil
		default:
		}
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
		case j := <-pushed:
			return j, nil
		case <-ctx.Done():
			return last, ctx.Err()
		case <-t.C:
		}
	}
}
