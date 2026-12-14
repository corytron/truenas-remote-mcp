package fake

// App log event source (app.container_log_follow, D32): core.subscribe with
// a name carrying the JSON arguments, ADDED events {data, timestamp}, and
// core.unsubscribe. A stopped app is refused after the reply with
// notify_unsubscribed carrying an error, as the middleware does.

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Container is one entry of an app's active_workloads.container_details.
type Container struct{ ID, Service, Image, State string }

// DefaultLogLines are the canned placeholder lines of a container with no
// SetLogs. They include ANSI escapes and secret-looking values on purpose.
var DefaultLogLines = []string{
	"starting service",
	"\x1b[32mINFO\x1b[0m listening on :8080",
	"connecting with password=hunter2 to db",
	"upstream replied after Bearer abc was sent",
	"plain line with\ttab and\x07bell",
}

type logSub struct {
	conn *conn
	name string
}

// SetAppContainers sets an app's state, and its running containers.
func (s *Server) SetAppContainers(name, state string, cs ...Container) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.apps[name]
	if !ok {
		return
	}
	a["state"] = state
	det := []map[string]any{}
	for _, c := range cs {
		det = append(det, map[string]any{"id": c.ID, "service_name": c.Service, "image": c.Image, "state": c.State})
	}
	a["active_workloads"] = map[string]any{"containers": len(det), "container_details": det}
}

// SeedLogApps installs placeholder apps for the log tool: nextcloud (two
// containers, web and db), jellyfin (one), adguard (STOPPED), and an app
// running this server's own image.
func (s *Server) SeedLogApps() {
	for _, n := range []string{"nextcloud", "jellyfin", "adguard", "mcp"} {
		s.SetApp(n, "1.0.0")
	}
	s.SetAppContainers("nextcloud", "RUNNING",
		Container{"c-nc-web", "web", "nextcloud:29", "running"}, Container{"c-nc-db", "db", "postgres:16", "running"})
	s.SetAppContainers("jellyfin", "RUNNING", Container{"c-jf", "jellyfin", "jellyfin/jellyfin:10", "running"})
	s.SetAppContainers("adguard", "STOPPED")
	s.SetAppContainers("mcp", "RUNNING", Container{"c-mcp", "app", "ghcr.io/corytron/truenas-remote-mcp:v1", "running"})
}

// SetLogs replaces the lines a container returns.
func (s *Server) SetLogs(containerID string, lines ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.logs == nil {
		s.logs = map[string][]string{}
	}
	s.logs[containerID] = lines
}

// LogSubscriptions is the number of log subscriptions currently open.
func (s *Server) LogSubscriptions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.logSubs)
}

// LogSubscribes is how many log subscriptions were ever made, with the
// tail_lines each asked for.
func (s *Server) LogSubscribes() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]int(nil), s.logTails...)
}

func (s *Server) subscribeLogs(c *conn, name string) (any, map[string]any) {
	var a struct {
		App       string `json:"app_name"`
		Container string `json:"container_id"`
		Tail      *int   `json:"tail_lines"`
	}
	if json.Unmarshal([]byte(strings.TrimPrefix(name, "app.container_log_follow:")), &a) != nil {
		return nil, rpcErr(-32602, "bad arguments", "EINVAL")
	}
	s.mu.Lock()
	if !s.roles[RoleAppsRead] {
		s.denied = append(s.denied, "core.subscribe")
		s.mu.Unlock()
		return nil, rpcErr(-32001, "Not authorized", "EACCES")
	}
	s.seq++
	id := fmt.Sprintf("logsub-%d", s.seq)
	app := s.apps[a.App]
	stopped := app == nil || app["state"] == "STOPPED"
	lines := DefaultLogLines
	if l, ok := s.logs[a.Container]; ok {
		lines = l
	}
	tail := len(lines)
	if a.Tail != nil {
		tail = *a.Tail
	}
	s.logTails = append(s.logTails, tail)
	if !stopped {
		if s.logSubs == nil {
			s.logSubs = map[string]*logSub{}
		}
		s.logSubs[id] = &logSub{c, name}
	}
	s.mu.Unlock()
	lines = lines[max(0, len(lines)-tail):]
	// The reply goes out after dispatch returns; the events follow it.
	time.AfterFunc(30*time.Millisecond, func() {
		if stopped {
			c.write(mustJSON(map[string]any{"jsonrpc": "2.0", "method": "notify_unsubscribed", "params": map[string]any{
				"id": id, "error": map[string]any{"error": 22, "reason": "App is not running", "errname": "EINVAL"}}}))
			return
		}
		for i, l := range lines {
			s.mu.Lock()
			_, open := s.logSubs[id]
			s.mu.Unlock()
			if !open {
				return
			}
			ts := fmt.Sprintf("2026-12-14 10:00:%02d.200043+00:00", i%60) // TrueNAS sends str(datetime) (#110)
			c.write(mustJSON(map[string]any{"jsonrpc": "2.0", "method": "collection_update", "params": map[string]any{
				"msg": "added", "collection": name, "id": fmt.Sprint(i), "fields": map[string]any{"data": l, "timestamp": ts}}}))
		}
	})
	return id, nil
}

func (s *Server) unsubscribe(c *conn, params []json.RawMessage) (any, map[string]any) {
	var id string
	if len(params) == 1 {
		_ = json.Unmarshal(params[0], &id)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unsubscribes++
	if ls, ok := s.logSubs[id]; ok && ls.conn == c {
		delete(s.logSubs, id)
	}
	return true, nil
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }
