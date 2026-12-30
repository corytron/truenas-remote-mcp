// Package fake is a fake TrueNAS middleware for tests (design §8, "Fake
// middleware"): a JSON-RPC 2.0 WebSocket server speaking just enough of
// /api/current for the client: auth.login_ex, core.subscribe, alert.list
// (with collection_update events) and app.query. It can script alert churn
// and app update cycles, drop connections, restart, send slow, garbage and
// oversized frames, reject bad keys, and refuse methods outside an allowed
// role set.
//
// It is deliberately independent of internal/truenas: the wire shapes here
// are written out by hand, so a client bug can't hide behind a shared type.
package fake

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// Roles the fake knows, and the method each one unlocks (as on 25.10.8).
const (
	RoleAlertListRead = "ALERT_LIST_READ"
	RoleAppsRead      = "APPS_READ"
	RoleAppsWrite     = "APPS_WRITE" // includes APPS_READ
)

// methodRole maps each method to its role; "" means any authenticated
// session (core.get_jobs only lists the caller's own jobs).
var methodRole = map[string]string{
	"alert.list":          RoleAlertListRead,
	"app.query":           RoleAppsRead,
	"app.upgrade_summary": RoleAppsRead,
	"app.upgrade":         RoleAppsWrite,
	"app.pull_images":     RoleAppsWrite,
	"app.start":           RoleAppsWrite,
	"app.stop":            RoleAppsWrite,
	"app.redeploy":        RoleAppsWrite,
	"core.get_jobs":       "",

	// Diagnosis reads (D36).
	"vm.query":                "VM_DEVICE_READ",
	"vm.get_available_memory": "VM_READ",
	"core.download":           "VM_READ",

	// VM management (D37).
	"vm.start": "VM_DEVICE_WRITE", "vm.stop": "VM_DEVICE_WRITE", "vm.restart": "VM_DEVICE_WRITE", "vm.poweroff": "VM_DEVICE_WRITE",
	"vm.suspend": "VM_DEVICE_WRITE", "vm.resume": "VM_DEVICE_WRITE", "vm.create": "VM_DEVICE_WRITE", "vm.update": "VM_DEVICE_WRITE",
	"vm.clone": "VM_DEVICE_WRITE", "vm.delete": "VM_DEVICE_WRITE", "vm.device.create": "VM_DEVICE_WRITE", "vm.device.update": "VM_DEVICE_WRITE",
	"vm.device.delete": "VM_DEVICE_WRITE", "vm.device.convert": "VM_DEVICE_WRITE",
	"vm.device.nic_attach_choices": "VM_DEVICE_READ", "vm.device.bind_choices": "VM_DEVICE_READ", "vm.device.disk_choices": "VM_DEVICE_READ",
	"vm.device.passthrough_device_choices": "VM_DEVICE_READ", "vm.device.usb_passthrough_choices": "VM_DEVICE_READ",
	"vm.device.iommu_enabled": "VM_DEVICE_READ", "vm.cpu_model_choices": "VM_READ", "vm.resolution_choices": "VM_READ",
	"pool.dataset.query":         "DATASET_READ",
	"system.general.config":      "SYSTEM_GENERAL_READ",
	"reporting.netdata_graphs":   "REPORTING_READ",
	"reporting.netdata_get_data": "REPORTING_READ",

	// Health reads (D30).
	"pool.query":              "POOL_READ",
	"pool.scrub.query":        "POOL_READ",
	"disk.query":              "DISK_READ",
	"disk.temperatures":       "REPORTING_READ",
	"pool.snapshottask.query": "SNAPSHOT_TASK_READ",
	"update.status":           "SYSTEM_UPDATE_READ",
	"update.config":           "SYSTEM_UPDATE_READ",
	"system.reboot.info":      "SYSTEM_GENERAL_READ",
	"system.version":          "",
	"certificate.query":       "CERTIFICATE_READ",
}

// healthReply is the canned answer of each health read (placeholder data).
func healthReply(method string, params []json.RawMessage) (any, bool) {
	switch method {
	case "pool.query":
		return []any{map[string]any{"name": "tank", "status": "ONLINE", "healthy": true, "status_code": "OK",
			"size": 1000, "allocated": 250, "free": 750, "fragmentation": "3", "scan": nil,
			"topology": map[string]any{"data": []any{map[string]any{"name": "mirror-0", "status": "ONLINE",
				"children": []any{map[string]any{"name": "g1", "disk": "sda", "status": "ONLINE", "children": []any{},
					"stats": map[string]any{"read_errors": 0, "write_errors": 0, "checksum_errors": 0}}}}}}}}, true
	case "pool.scrub.query":
		return []any{map[string]any{"pool_name": "tank", "enabled": true, "threshold": 35,
			"schedule": map[string]any{"minute": "00", "hour": "00", "dom": "*", "month": "*", "dow": "7"}}}, true
	case "disk.query":
		// Like TrueNAS 25.10, pool is filled only with extra.pools (#84).
		var pool any
		if len(params) > 1 {
			var o struct {
				Extra struct {
					Pools bool `json:"pools"`
				} `json:"extra"`
			}
			if json.Unmarshal(params[1], &o) == nil && o.Extra.Pools {
				pool = "tank"
			}
		}
		return []any{map[string]any{"name": "sda", "model": "Example Disk", "size": 4000000000000, "type": "HDD", "rotationrate": 7200, "pool": pool}}, true
	case "disk.temperatures":
		return map[string]any{"sda": 31.0}, true
	case "pool.snapshottask.query":
		return []any{}, true
	case "update.status":
		return map[string]any{"code": "NORMAL", "status": map[string]any{"current_version": map[string]any{"train": "TrueNAS-SCALE-Goldeye"}, "new_version": nil}, "error": nil}, true
	case "update.config":
		return map[string]any{"autocheck": true}, true
	case "system.reboot.info":
		return map[string]any{"reboot_required_reasons": []any{}}, true
	case "system.version":
		return "TrueNAS-25.10.8", true
	case "certificate.query":
		return []any{map[string]any{"name": "default", "common": "localhost", "until": "Tue Jan 19 13:07:45 2027", "expired": false}}, true
	}
	return nil, false
}

// Call is one recorded write (app.upgrade, app.pull_images, app.start, app.stop or app.redeploy).
type Call struct {
	Method string
	Params []json.RawMessage
}

// Options configure a Server.
type Options struct {
	Username string   // default "truenas-mcp"
	APIKey   string   // default "1-testkey"
	Roles    []string // nil means both read roles
	// AuthDelay mimics the middleware sleeping on a bad key.
	AuthDelay time.Duration
}

// Server is a running fake. Create with New; it listens on a loopback port
// with a self-signed certificate.
type Server struct {
	opts Options
	cert tls.Certificate

	mu      sync.Mutex
	srv     *httptest.Server
	addr    string
	conns   map[*conn]struct{}
	alerts  map[string]map[string]any
	order   []string
	apps    map[string]map[string]any
	seq     int
	latency time.Duration
	roles   map[string]bool

	beforeList   func()
	logins       int
	badLogins    int
	denied       []string // methods refused for lack of a role
	unsubscribes int
	subscribes   int
	jobSubs      int  // core.get_jobs subscriptions made
	noJobEvents  bool // SetJobEvents(false): the fake never pushes job events

	calls       map[string]int // authorized calls per method
	jobProgress map[string]any // SetJobProgress; nil: none

	jobs     map[int64]map[string]any
	jobState string // final state of the next jobs: SUCCESS (default), FAILED or RUNNING (never ends)
	jobErr   string
	// dropWriteReply starts write jobs but never answers the request (a
	// lost reply); hideJobs makes core.get_jobs return no jobs.
	dropWriteReply, hideJobs bool
	// jobDur keeps write jobs RUNNING for that long before they end as
	// jobState says; jobEnd is when each such job ends; maxInFlight is the
	// most jobs that were running at once.
	jobDur      time.Duration
	jobEnd      map[int64]time.Time
	maxInFlight int
	writes      []Call

	vmx vmState // vm.go

	logs     map[string][]string // container id -> lines (logs.go)
	logSubs  map[string]*logSub
	logTails []int
}

type conn struct {
	ws         *websocket.Conn
	subscribed bool
	jobsub     bool // subscribed to core.get_jobs (guarded by Server.mu)
	authed     bool
	wmu        sync.Mutex
}

// New starts a server. Close it with Close (tests: defer s.Close()).
func New(opts Options) *Server {
	if opts.Username == "" {
		opts.Username = "truenas-mcp"
	}
	if opts.APIKey == "" {
		opts.APIKey = "1-testkey"
	}
	s := &Server{
		opts:   opts,
		conns:  map[*conn]struct{}{},
		alerts: map[string]map[string]any{},
		apps:   map[string]map[string]any{},
		jobs:   map[int64]map[string]any{},
		calls:  map[string]int{},
		jobEnd: map[int64]time.Time{},
		cert:   selfSigned(),
	}
	s.SetRoles(opts.Roles...)
	s.start("127.0.0.1:0")
	return s
}

// URL is the endpoint to give the client, e.g. wss://127.0.0.1:PORT/api/current.
func (s *Server) URL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return "wss://" + s.addr + "/api/current"
}

// Fingerprint is the SHA-256 of the server certificate, hex.
func (s *Server) Fingerprint() string {
	sum := sha256.Sum256(s.cert.Certificate[0])
	return hex.EncodeToString(sum[:])
}

// Username and APIKey are the credentials the server accepts.
func (s *Server) Username() string { return s.opts.Username }
func (s *Server) APIKey() string   { return s.opts.APIKey }

func (s *Server) start(addr string) {
	h := http.NewServeMux()
	h.HandleFunc("/api/current", s.handle)
	h.HandleFunc("/_download/", s.download)
	l, err := net.Listen("tcp", addr)
	if err != nil {
		panic(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.Listener.Close()
	srv.Listener = l
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{s.cert}}
	srv.StartTLS()
	s.mu.Lock()
	s.srv, s.addr = srv, l.Addr().String()
	s.mu.Unlock()
}

// Close shuts the server down for good.
func (s *Server) Close() { s.Stop() }

// Stop drops every connection and stops listening (a NAS reboot, part one).
func (s *Server) Stop() {
	s.mu.Lock()
	srv := s.srv
	s.srv = nil
	cs := s.connsLocked()
	s.mu.Unlock()
	for _, c := range cs {
		c.ws.CloseNow()
	}
	if srv != nil {
		srv.CloseClientConnections()
		srv.Close()
	}
}

// Restart listens again on the same address with the same certificate and
// the same alert and app state. Stop must have been called.
func (s *Server) Restart() {
	s.mu.Lock()
	addr := s.addr
	s.mu.Unlock()
	s.start(addr)
}

// DropConnections closes every client connection but keeps listening.
func (s *Server) DropConnections() {
	s.mu.Lock()
	cs := s.connsLocked()
	s.mu.Unlock()
	for _, c := range cs {
		c.ws.CloseNow()
	}
}

func (s *Server) connsLocked() []*conn {
	cs := make([]*conn, 0, len(s.conns))
	for c := range s.conns {
		cs = append(cs, c)
	}
	return cs
}

// SetRoles sets the roles the API key's user holds; none given = both read
// roles. Takes effect on the next request.
func (s *Server) SetRoles(roles ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if roles == nil {
		roles = []string{RoleAlertListRead, RoleAppsRead}
	}
	s.roles = map[string]bool{}
	for _, r := range roles {
		s.roles[r] = true
		if r == RoleAppsWrite {
			s.roles[RoleAppsRead] = true
		}
		if r == "VM_DEVICE_READ" || r == "VM_DEVICE_WRITE" { // includes VM_READ
			s.roles["VM_READ"] = true
		}
		if r == "VM_DEVICE_WRITE" {
			s.roles["VM_DEVICE_READ"] = true
			s.roles["DATASET_READ"] = true
		}
	}
}

// SetLatency delays every response.
func (s *Server) SetLatency(d time.Duration) {
	s.mu.Lock()
	s.latency = d
	s.mu.Unlock()
}

// Stats: counters for assertions.
type Stats struct {
	Logins, BadLogins, Subscribes int
	Denied                        []string
	Connections                   int
}

func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Stats{s.logins, s.badLogins, s.subscribes, append([]string(nil), s.denied...), len(s.conns)}
}

// ---- scripting: alerts ----

// AddAlert adds an alert and notifies subscribers (ADDED). klass identifies
// the kind; the returned id is the alert's id.
func (s *Server) AddAlert(klass, level, text string) string {
	s.mu.Lock()
	s.seq++
	id := fmt.Sprintf("alert-%d", s.seq)
	now := time.Now().UnixMilli()
	a := map[string]any{
		"id": id, "uuid": id + "-uuid", "source": "", "klass": klass,
		"args": map[string]any{"detail": text}, "node": "Controller A",
		"key": `"` + id + `"`, "datetime": map[string]any{"$date": now},
		"last_occurrence": map[string]any{"$date": now}, "dismissed": false,
		"mail": nil, "text": text, "level": level, "formatted": text, "one_shot": false,
	}
	s.alerts[id] = a
	s.order = append(s.order, id)
	s.mu.Unlock()
	s.broadcast("ADDED", id, a)
	return id
}

// SetLevel changes an alert's level (CHANGED).
func (s *Server) SetLevel(id, level string) {
	s.change(id, func(a map[string]any) { a["level"] = level })
}

// Dismiss marks an alert dismissed (CHANGED).
func (s *Server) Dismiss(id string) { s.change(id, func(a map[string]any) { a["dismissed"] = true }) }

// Reoccur bumps last_occurrence (CHANGED).
func (s *Server) Reoccur(id string) {
	s.change(id, func(a map[string]any) { a["last_occurrence"] = map[string]any{"$date": time.Now().UnixMilli()} })
}

func (s *Server) change(id string, f func(map[string]any)) {
	s.mu.Lock()
	a, ok := s.alerts[id]
	if !ok {
		s.mu.Unlock()
		return
	}
	f(a)
	cp := cloneMap(a)
	s.mu.Unlock()
	s.broadcast("CHANGED", id, cp)
}

// Clear removes an alert (REMOVED).
func (s *Server) Clear(id string) {
	s.mu.Lock()
	if _, ok := s.alerts[id]; !ok {
		s.mu.Unlock()
		return
	}
	delete(s.alerts, id)
	for i, o := range s.order {
		if o == id {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
	s.mu.Unlock()
	s.broadcast("REMOVED", id, nil)
}

// AddAlertQuietly adds an alert without an event: for changes that happen
// "while the client was away".
func (s *Server) AddAlertQuietly(klass, level, text string) string {
	s.mu.Lock()
	s.seq++
	id := fmt.Sprintf("alert-%d", s.seq)
	now := time.Now().UnixMilli()
	s.alerts[id] = map[string]any{
		"id": id, "uuid": id + "-uuid", "source": "", "klass": klass, "args": nil,
		"node": "Controller A", "key": `"` + id + `"`,
		"datetime": map[string]any{"$date": now}, "last_occurrence": map[string]any{"$date": now},
		"dismissed": false, "mail": nil, "text": text, "level": level, "formatted": text, "one_shot": false,
	}
	s.order = append(s.order, id)
	s.mu.Unlock()
	return id
}

// ClearQuietly removes an alert without an event.
func (s *Server) ClearQuietly(id string) {
	s.mu.Lock()
	delete(s.alerts, id)
	for i, o := range s.order {
		if o == id {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
	s.mu.Unlock()
}

// BeforeList sets a hook that runs on every alert.list request after the
// request is read and before the reply is built, with no lock held. Events
// the hook emits reach a subscribed client before the list does.
func (s *Server) BeforeList(f func()) {
	s.mu.Lock()
	s.beforeList = f
	s.mu.Unlock()
}

// ---- scripting: apps ----

// SetApp installs or replaces an app with no update pending.
func (s *Server) SetApp(name, version string) {
	s.mu.Lock()
	s.apps[name] = map[string]any{
		"name": name, "id": name, "state": "RUNNING", "upgrade_available": false,
		"image_updates_available": false, "latest_version": nil, "version": version,
		"human_version": version + "_1.0", "custom_app": false, "migrated": false,
	}
	s.mu.Unlock()
}

// OfferUpdate makes a catalog update available (upgrade_available, latest_version).
func (s *Server) OfferUpdate(name, latest string) {
	s.mu.Lock()
	if a, ok := s.apps[name]; ok {
		a["upgrade_available"], a["latest_version"] = true, latest
	}
	s.mu.Unlock()
}

// OfferImageUpdate flags an image-only update.
func (s *Server) OfferImageUpdate(name string) {
	s.mu.Lock()
	if a, ok := s.apps[name]; ok {
		a["image_updates_available"] = true
	}
	s.mu.Unlock()
}

// ApplyUpdate completes an update cycle: installed version moves to latest
// (if offered) and both flags clear.
func (s *Server) ApplyUpdate(name string) {
	s.mu.Lock()
	if a, ok := s.apps[name]; ok {
		if l, ok := a["latest_version"].(string); ok {
			a["version"], a["human_version"] = l, l+"_1.0"
		}
		a["upgrade_available"], a["image_updates_available"], a["latest_version"] = false, false, nil
	}
	s.mu.Unlock()
}

// SetAppState sets an app's state (RUNNING, STOPPED, CRASHED, ...).
func (s *Server) SetAppState(name, state string) {
	s.mu.Lock()
	if a, ok := s.apps[name]; ok {
		a["state"] = state
	}
	s.mu.Unlock()
}

// SetJobOutcome sets how the next write jobs (app.upgrade, app.pull_images,
// app.start, app.stop, app.redeploy) end:
// "SUCCESS" (default; the update is applied), "FAILED" (with errMsg), or
// "RUNNING" (the job never finishes).
func (s *Server) SetJobOutcome(state, errMsg string) {
	s.mu.Lock()
	s.jobState = state
	s.jobErr = errMsg
	s.mu.Unlock()
}

// SetJobDuration makes the next write jobs take d to end (as SetJobOutcome
// says, SUCCESS by default), so tests can run jobs side by side.
func (s *Server) SetJobDuration(d time.Duration) { s.mu.Lock(); s.jobDur = d; s.mu.Unlock() }

// MaxJobsInFlight is the most write jobs that were running at the same time
// (only counted for jobs with a duration).
func (s *Server) MaxJobsInFlight() int { s.mu.Lock(); defer s.mu.Unlock(); return s.maxInFlight }

// JobsInFlight is how many write jobs with a duration are running now.
func (s *Server) JobsInFlight() int { s.mu.Lock(); defer s.mu.Unlock(); return s.inFlightLocked() }

func (s *Server) inFlightLocked() int {
	n, now := 0, time.Now()
	for _, end := range s.jobEnd {
		if now.Before(end) {
			n++
		}
	}
	return n
}

// SetDropWriteReply makes write calls start their job but never answer.
func (s *Server) SetDropWriteReply(v bool) { s.mu.Lock(); s.dropWriteReply = v; s.mu.Unlock() }

// ClearLatestVersion leaves the app's update pending with latest_version null,
// as TrueNAS reports it for some apps.
func (s *Server) ClearLatestVersion(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apps[name]["latest_version"] = nil
}

// SetJobProgress sets the progress every job now reports.
func (s *Server) SetJobProgress(percent float64, text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.jobProgress = map[string]any{"percent": percent, "description": text}
}

// CallCount is how many authorized calls of method were received.
func (s *Server) CallCount(method string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[method]
}

// idMatches applies a core.get_jobs filter on id: ["id", "=", n] or
// ["id", "in", [n, ...]].
func idMatches(f []any, id int64) bool {
	if f[1] == "in" {
		l, _ := f[2].([]any)
		for _, v := range l {
			if n, ok := v.(float64); ok && int64(n) == id {
				return true
			}
		}
		return false
	}
	n, ok := f[2].(float64)
	return ok && int64(n) == id
}

// SetHideJobs makes core.get_jobs return no jobs (a job that vanished).
func (s *Server) SetHideJobs(v bool) { s.mu.Lock(); s.hideJobs = v; s.mu.Unlock() }

// dropReply is a dispatch result that sends no response.
var dropReply = &struct{ drop bool }{true}

// Writes returns every write call received, in order.
func (s *Server) Writes() []Call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Call(nil), s.writes...)
}

// startJobLocked records a write and creates its job.
func (s *Server) startJobLocked(method string, params []json.RawMessage) int64 {
	s.writes = append(s.writes, Call{Method: method, Params: params})
	var name string
	if len(params) > 0 {
		_ = json.Unmarshal(params[0], &name)
	}
	id := int64(len(s.jobs) + 1)
	args := make([]any, 0, len(params))
	for _, p := range params {
		var v any
		_ = json.Unmarshal(p, &v)
		args = append(args, v)
	}
	job := map[string]any{"id": id, "method": method, "arguments": args, "state": "RUNNING", "error": nil,
		"time_started": map[string]any{"$date": time.Now().UnixMilli()}}
	switch s.jobState {
	case "", "SUCCESS":
		job["state"] = "SUCCESS"
		if a, ok := s.apps[name]; ok && method == "app.stop" {
			a["state"] = "STOPPED"
			a["active_workloads"] = map[string]any{"containers": 0, "container_details": []map[string]any{}}
		} else if ok && (method == "app.start" || method == "app.redeploy") {
			a["state"] = "RUNNING"
		} else if ok {
			if l, ok := a["latest_version"].(string); ok && method == "app.upgrade" {
				a["version"], a["human_version"] = l, l+"_1.0"
				a["upgrade_available"], a["latest_version"] = false, nil
			}
			a["image_updates_available"] = false
		}
	case "FAILED":
		job["state"], job["error"] = "FAILED", s.jobErr
	}
	if s.jobDur > 0 && job["state"] != "RUNNING" {
		job["_final"], job["_error"] = job["state"], job["error"]
		job["state"], job["error"] = "RUNNING", nil
		s.jobEnd[id] = time.Now().Add(s.jobDur)
		if n := s.inFlightLocked(); n > s.maxInFlight {
			s.maxInFlight = n
		}
	}
	s.jobs[id] = job
	s.pushJobLocked("ADDED", id)
	if fin, ok := job["_final"]; ok && s.jobDur > 0 {
		_ = fin
		time.AfterFunc(s.jobDur, func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.pushJobLocked("CHANGED", id)
		})
	}
	return id
}

// SetJobEvents turns the pushed core.get_jobs events on (the default) or off,
// so a test can exercise the polling fallback.
func (s *Server) SetJobEvents(on bool) { s.mu.Lock(); s.noJobEvents = !on; s.mu.Unlock() }

// JobSubscribes is how many core.subscribe("core.get_jobs") calls were made.
func (s *Server) JobSubscribes() int { s.mu.Lock(); defer s.mu.Unlock(); return s.jobSubs }

// pushJobLocked sends job id as a collection_update (ADDED or CHANGED, full
// job in fields) to the connections subscribed to core.get_jobs. The caller
// holds s.mu; the writes happen on their own goroutine.
func (s *Server) pushJobLocked(kind string, id int64) {
	if s.noJobEvents || s.hideJobs {
		return
	}
	j := cloneMap(s.jobs[id])
	if fin, ok := j["_final"]; ok {
		if !time.Now().Before(s.jobEnd[id]) {
			j["state"], j["error"] = fin, j["_error"]
		}
		delete(j, "_final")
		delete(j, "_error")
	}
	var cs []*conn
	for c := range s.conns {
		if c.jobsub {
			cs = append(cs, c)
		}
	}
	if len(cs) == 0 {
		return
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "collection_update",
		"params": map[string]any{"msg": kind, "collection": "core.get_jobs", "id": id, "fields": j}})
	go func() {
		for _, c := range cs {
			c.write(b)
		}
	}()
}

// ---- scripting: bad frames ----

// SendRaw writes one text frame, as is, to every connection (garbage,
// oversized frames, ...).
func (s *Server) SendRaw(payload []byte) {
	s.mu.Lock()
	cs := s.connsLocked()
	s.mu.Unlock()
	for _, c := range cs {
		c.write(payload)
	}
}

// ---- wire ----

func (c *conn) write(b []byte) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = c.ws.Write(ctx, websocket.MessageText, b)
}

func (s *Server) broadcast(kind, id string, fields map[string]any) {
	params := map[string]any{"msg": strings.ToLower(kind), "collection": "alert.list", "id": id}
	if fields != nil {
		params["fields"] = fields
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "collection_update", "params": params})
	s.mu.Lock()
	var cs []*conn
	for c := range s.conns {
		if c.subscribed {
			cs = append(cs, c)
		}
	}
	s.mu.Unlock()
	for _, c := range cs {
		c.write(b)
	}
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	ws.SetReadLimit(1 << 20)
	c := &conn{ws: ws}
	s.mu.Lock()
	s.conns[c] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
		ws.CloseNow()
	}()
	for {
		_, data, err := ws.Read(r.Context())
		if err != nil {
			return
		}
		var req struct {
			ID     json.RawMessage   `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		if json.Unmarshal(data, &req) != nil {
			continue
		}
		result, rerr := s.dispatch(c, req.Method, req.Params)
		if result == dropReply {
			continue
		}
		s.mu.Lock()
		lat := s.latency
		s.mu.Unlock()
		if lat > 0 {
			time.Sleep(lat)
		}
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		if rerr != nil {
			resp["error"] = rerr
		} else {
			resp["result"] = result
		}
		b, _ := json.Marshal(resp)
		if req.Method == "reporting.netdata_get_data" {
			s.mu.Lock()
			s.vmx.maxReply = max(s.vmx.maxReply, len(b))
			s.mu.Unlock()
		}
		c.write(b)
	}
}

func rpcErr(code int, msg, errname string) map[string]any {
	return map[string]any{"code": code, "message": msg, "data": map[string]any{"errname": errname}}
}

func (s *Server) dispatch(c *conn, method string, params []json.RawMessage) (any, map[string]any) {
	switch method {
	case "auth.login_ex":
		var p struct {
			Mechanism, Username string
			APIKey              string `json:"api_key"`
		}
		if len(params) == 1 {
			_ = json.Unmarshal(params[0], &p)
		}
		s.mu.Lock()
		ok := p.Mechanism == "API_KEY_PLAIN" && p.Username == s.opts.Username && p.APIKey == s.opts.APIKey
		if ok {
			s.logins++
		} else {
			s.badLogins++
		}
		s.mu.Unlock()
		if !ok {
			time.Sleep(s.opts.AuthDelay)
			return map[string]any{"response_type": "AUTH_ERR"}, nil
		}
		c.authed = true
		return map[string]any{"response_type": "SUCCESS", "user_info": map[string]any{"pw_name": p.Username}}, nil
	case "core.subscribe":
		if !c.authed {
			return nil, rpcErr(-32001, "Not authenticated", "EACCES")
		}
		var name string
		if len(params) == 1 {
			_ = json.Unmarshal(params[0], &name)
		}
		if strings.HasPrefix(name, "app.container_log_follow:") {
			return s.subscribeLogs(c, name)
		}
		if strings.HasPrefix(name, "app.stats:") {
			return s.subscribeStats(c, name)
		}
		if name == "core.get_jobs" {
			s.mu.Lock()
			c.jobsub = true
			s.jobSubs++
			s.mu.Unlock()
			return "sub-jobs", nil
		}
		if name != "alert.list" {
			return nil, rpcErr(-32602, "unknown event", "EINVAL")
		}
		s.mu.Lock()
		c.subscribed = true
		s.subscribes++
		s.mu.Unlock()
		return "sub-1", nil
	case "core.unsubscribe":
		return s.unsubscribe(c, params)
	}
	role, known := methodRole[method]
	if !known {
		return nil, rpcErr(-32601, "Method does not exist", "ENOMETHOD")
	}
	if !c.authed {
		return nil, rpcErr(-32001, "Not authenticated", "EACCES")
	}
	if method == "alert.list" {
		s.mu.Lock()
		hook := s.beforeList
		s.mu.Unlock()
		if hook != nil {
			hook()
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if role != "" && !s.roles[role] {
		s.denied = append(s.denied, method)
		return nil, rpcErr(-32001, "Not authorized", "EACCES")
	}
	s.calls[method]++
	if v, ok := healthReply(method, params); ok {
		return v, nil
	}
	if v, e, ok := s.vmWriteReply(method, params); ok {
		return v, e
	}
	if v, ok := s.vmReply(method, params); ok {
		return v, nil
	}
	switch method {
	case "alert.list":
		out := make([]map[string]any, 0, len(s.order))
		for _, id := range s.order {
			out = append(out, cloneMap(s.alerts[id]))
		}
		return out, nil
	case "app.upgrade_summary":
		var name string
		if len(params) > 0 {
			_ = json.Unmarshal(params[0], &name)
		}
		a, ok := s.apps[name]
		if !ok {
			return nil, rpcErr(-32001, "App not found", "ENOENT")
		}
		latest, _ := a["latest_version"].(string)
		if latest == "" {
			latest, _ = a["version"].(string)
		}
		return map[string]any{
			"latest_version": latest, "latest_human_version": latest + "_1.0",
			"upgrade_version": latest, "upgrade_human_version": latest + "_1.0",
			"available_versions_for_upgrade": []map[string]any{{"version": latest, "human_version": latest + "_1.0"}},
			"changelog":                      "Fixes for " + name,
		}, nil
	case "app.upgrade", "app.pull_images", "app.start", "app.stop", "app.redeploy":
		id := s.startJobLocked(method, params)
		if s.dropWriteReply {
			return dropReply, nil
		}
		return id, nil
	case "core.get_jobs":
		var filters [][]any
		if len(params) > 0 {
			_ = json.Unmarshal(params[0], &filters)
		}
		out := []map[string]any{}
		limit := 0
		if len(params) > 1 { // [filters, {order_by: ["-id"], limit}]
			var o struct {
				Limit int `json:"limit"`
			}
			_ = json.Unmarshal(params[1], &o)
			limit = o.Limit
		}
		for id, j := range s.jobs {
			if len(filters) == 1 && len(filters[0]) == 3 && filters[0][0] == "id" {
				if !idMatches(filters[0], id) {
					continue
				}
			}
			if len(filters) == 1 && len(filters[0]) == 3 && filters[0][0] == "method" && filters[0][2] != j["method"] {
				continue
			}
			if s.hideJobs {
				continue
			}
			c := cloneMap(j)
			if s.jobProgress != nil {
				c["progress"] = s.jobProgress
			}
			if fin, ok := c["_final"]; ok {
				if now := time.Now(); !now.Before(s.jobEnd[id]) {
					c["state"], c["error"] = fin, c["_error"]
				}
				delete(c, "_final")
				delete(c, "_error")
			}
			out = append(out, c)
		}
		if len(params) > 1 { // newest first, then the limit
			sort.Slice(out, func(i, j int) bool { return out[i]["id"].(int64) > out[j]["id"].(int64) })
			if limit > 0 && len(out) > limit {
				out = out[:limit]
			}
		}
		return out, nil
	default: // app.query
		out := make([]map[string]any, 0, len(s.apps))
		for _, a := range s.apps {
			out = append(out, cloneMap(a))
		}
		return out, nil
	}
}

func cloneMap(m map[string]any) map[string]any {
	c := make(map[string]any, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

// statsFields is the canned app.stats event (placeholder apps; rates are
// per second, as TrueNAS sends them).
var statsFields = []any{
	map[string]any{"app_name": "nextcloud", "memory": 536870912, "cpu_usage": 3.5,
		"blkio": map[string]any{"read": 4096, "write": 8192},
		"networks": []any{map[string]any{"interface_name": "eth0", "rx_bytes": 1000, "tx_bytes": 500},
			map[string]any{"interface_name": "eth1", "rx_bytes": 24, "tx_bytes": 12}}},
	map[string]any{"app_name": "adguard", "memory": 104857600, "cpu_usage": 0.4,
		"blkio":    map[string]any{"read": 0, "write": 1024},
		"networks": []any{map[string]any{"interface_name": "eth0", "rx_bytes": 200, "tx_bytes": 300}}},
}

// Unsubscribes is how many core.unsubscribe calls the server has seen.
func (s *Server) Unsubscribes() int { s.mu.Lock(); defer s.mu.Unlock(); return s.unsubscribes }

// subscribeStats answers core.subscribe for an app.stats source (APPS_READ)
// and sends the canned event after a short delay, as a collection_update
// ADDED whose collection is the subscribed name.
func (s *Server) subscribeStats(c *conn, name string) (any, map[string]any) {
	s.mu.Lock()
	ok := s.roles[RoleAppsRead]
	s.mu.Unlock()
	if !ok {
		s.mu.Lock()
		s.denied = append(s.denied, "app.stats")
		s.mu.Unlock()
		return nil, rpcErr(-32001, "Not authorized", "EACCES")
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "collection_update",
		"params": map[string]any{"msg": "ADDED", "collection": name, "id": "stats", "fields": statsFields}})
	time.AfterFunc(50*time.Millisecond, func() { c.write(b) })
	return "sub-stats", nil
}
