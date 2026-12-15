// Package truenas is the TrueNAS middleware client (design §4): JSON-RPC 2.0
// over a WebSocket at /api/current, API-key login, pinned TLS, an alert
// mirror kept current by core.subscribe("alert.list") plus a full resync on
// every (re)connect, and app.query.
//
// The surface the change tracker (#4) uses is small:
//
//	c, _ := truenas.New(cfg)
//	go c.Run(ctx)                 // connect, mirror, reconnect until ctx ends
//	alerts, gen, st := c.Snapshot() // alerts plus how fresh they are (st.Connected)
//	for ev := range c.Events()    // hints that something changed
//	apps, err := c.Apps(ctx)      // app.query on demand
//
// Snapshot is authoritative; Events are hints (a slow consumer may miss some,
// see Dropped). Every successful resync emits EventResync.
package truenas

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

// Errors callers can test with errors.Is.
var (
	ErrAuth         = errors.New("truenas: login rejected")
	ErrNotConnected = errors.New("truenas: not connected")
	// ErrLinkDropped marks a call that was sent (or was being sent) when the
	// link failed: no answer will come. It also matches ErrNotConnected. A
	// call refused before sending is plain ErrNotConnected (D35).
	ErrLinkDropped = errors.New("truenas: link dropped during the call")
)

// EventKind says what an Event is.
type EventKind int

const (
	// EventResync: the alert mirror was replaced after (re)connecting.
	EventResync EventKind = iota + 1
	EventAdded
	EventChanged
	EventRemoved
)

func (k EventKind) String() string {
	switch k {
	case EventResync:
		return "resync"
	case EventAdded:
		return "added"
	case EventChanged:
		return "changed"
	case EventRemoved:
		return "removed"
	}
	return "unknown"
}

// Event is a change to the alert mirror. Alert is set for added/changed and,
// when the middleware sent fields, for removed; ID is always set except for
// resync.
type Event struct {
	Kind  EventKind
	ID    string
	Alert *Alert
}

// Config configures a Client.
type Config struct {
	// URL is the WebSocket endpoint, e.g. "wss://192.0.2.8/api/current".
	URL string
	// Username and APIKey are the dedicated service user's credentials (design §4).
	Username string
	APIKey   string
	// Fingerprint is the SHA-256 of the NAS certificate (DER), hex, colons
	// optional. When empty the client never connects and never sends
	// credentials: it only reads and logs the certificate fingerprint (design
	// §4, D25) every ProbeInterval, for the owner to verify and configure.
	Fingerprint string
	// ProbeInterval is the retry period of that read. Default 5 min.
	ProbeInterval time.Duration

	Logger *slog.Logger

	// Backoff for reconnects. Defaults: 1 s initial, 5 min cap, session
	// counts as stable after 30 s.
	BackoffInitial time.Duration
	BackoffMax     time.Duration
	StableAfter    time.Duration

	RequestTimeout time.Duration // default 30 s
	PingInterval   time.Duration // default 30 s
	MaxFrameBytes  int64         // default 8 MiB
	EventBuffer    int           // default 1024
}

// String renders the Config with the API key redacted, so %v and %+v never
// print it.
func (c Config) String() string {
	return fmt.Sprintf("truenas.Config{URL:%q Username:%q APIKey:[redacted] Fingerprint:%q}", c.URL, c.Username, c.Fingerprint)
}

// GoString covers %#v.
func (c Config) GoString() string { return c.String() }

// LogValue implements slog.LogValuer: the API key is never logged.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("url", c.URL),
		slog.String("username", c.Username),
		slog.String("api_key", "[redacted]"),
		slog.String("fingerprint", c.Fingerprint),
	)
}

// maxResyncBuffer caps events held while a resync is in flight; past it the
// session is dropped and the reconnect resyncs from scratch.
const maxResyncBuffer = 10000

// Status is a point-in-time view of the connection for health reporting.
type Status struct {
	Connected  bool
	LastSync   time.Time // alert mirror last confirmed current (resync, event or ping)
	LastError  string    // last connection or login failure, "" if none
	Attempts   int       // connection attempts so far
	LoginFails int       // consecutive rejected logins
	Dropped    uint64    // events dropped because the consumer lagged
}

// Client talks to one TrueNAS middleware. Safe for concurrent use.
type Client struct {
	cfg    Config
	log    *slog.Logger
	pin    []byte
	events chan Event

	dropped atomic.Uint64
	nextID  atomic.Int64

	mu       sync.Mutex
	conn     *websocket.Conn // nil unless logged in (ready for RPC)
	sess     uint64          // current session id; bumped at start and end of each session
	syncedAt time.Time       // when the current session finished its first sync
	pending  map[int64]chan frame
	alerts   map[string]Alert
	gen      uint64
	synced   bool
	buffer   []Event // events received while a resync is in flight
	resyncng bool
	status   Status
	subs     map[string][]*Subscription // event-source subscriptions by name (events.go)

	jobs  jobHub    // job-completion waiters (jobs.go; own lock)
	stats statsWarm // warm app.stats subscription (stats.go; own lock)
}

// New validates cfg and returns a Client. It does not connect; call Run.
func New(cfg Config) (*Client, error) {
	if !strings.HasPrefix(cfg.URL, "wss://") {
		return nil, errors.New("truenas: URL must be wss://")
	}
	if cfg.Username == "" || cfg.APIKey == "" {
		return nil, errors.New("truenas: username and api key are required")
	}
	var pin []byte // nil: probe-only mode
	if strings.TrimSpace(cfg.Fingerprint) != "" {
		var err error
		if pin, err = ParseFingerprint(cfg.Fingerprint); err != nil {
			return nil, err
		}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&cfg.BackoffInitial, time.Second)
	def(&cfg.BackoffMax, 5*time.Minute)
	def(&cfg.StableAfter, 30*time.Second)
	def(&cfg.RequestTimeout, 30*time.Second)
	def(&cfg.PingInterval, 30*time.Second)
	def(&cfg.ProbeInterval, 5*time.Minute)
	if cfg.MaxFrameBytes <= 0 {
		cfg.MaxFrameBytes = 8 << 20
	}
	if cfg.EventBuffer <= 0 {
		cfg.EventBuffer = 1024
	}
	return &Client{
		cfg:     cfg,
		log:     cfg.Logger,
		pin:     pin,
		events:  make(chan Event, cfg.EventBuffer),
		pending: map[int64]chan frame{},
		alerts:  map[string]Alert{},
	}, nil
}

// ParseFingerprint decodes a SHA-256 fingerprint ("ab:cd:..." or plain hex).
func ParseFingerprint(s string) ([]byte, error) {
	s = strings.ReplaceAll(strings.TrimSpace(s), ":", "")
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != sha256.Size {
		return nil, errors.New("truenas: fingerprint must be a SHA-256 in hex (32 bytes)")
	}
	return b, nil
}

// Events returns the event channel. It is never closed.
func (c *Client) Events() <-chan Event { return c.events }

// State says how fresh a Snapshot is. It is read under the same lock as the
// alerts, so the two can't disagree.
type State struct {
	// Synced: a first sync has completed (the mirror holds real data).
	Synced bool
	// Connected: the session is logged in and subscribed right now. When
	// false the alerts are the last known state and may be stale.
	Connected bool
	// LastSync is when the alert mirror was last confirmed current: a full
	// alert.list, an applied alert event, or a successful keepalive ping
	// while synced and connected.
	LastSync time.Time
}

// Live reports whether the snapshot reflects the NAS as of now.
func (s State) Live() bool { return s.Synced && s.Connected }

// Snapshot returns a copy of the mirrored alerts (sorted by id), a
// generation counter that increases on every change, and the state of the
// mirror. While disconnected the last known alerts are returned with
// State.Connected false; consumers must not treat them as live.
func (c *Client) Snapshot() (alerts []Alert, gen uint64, st State) {
	c.mu.Lock()
	defer c.mu.Unlock()
	alerts = make([]Alert, 0, len(c.alerts))
	for _, a := range c.alerts {
		alerts = append(alerts, a)
	}
	sort.Slice(alerts, func(i, j int) bool { return alerts[i].Ident() < alerts[j].Ident() })
	return alerts, c.gen, State{Synced: c.synced, Connected: c.status.Connected, LastSync: c.status.LastSync}
}

// Status reports connection health.
func (c *Client) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.status
	s.Dropped = c.dropped.Load()
	return s
}

// Apps runs app.query and returns every installed app.
func (c *Client) Apps(ctx context.Context) ([]App, error) {
	var apps []App
	sel := map[string]any{"select": []string{"name", "id", "state", "upgrade_available", "image_updates_available",
		"version", "human_version", "latest_version", "custom_app", "migrated"}}
	if err := c.query(ctx, "app.query", []any{[]any{}, sel}, &apps); err != nil {
		return nil, err
	}
	return apps, nil
}

// Run connects and keeps the mirror current until ctx ends, reconnecting with
// jittered exponential backoff. It always returns ctx.Err().
func (c *Client) Run(ctx context.Context) error {
	if c.pin == nil {
		return c.probeLoop(ctx)
	}
	delay := c.cfg.BackoffInitial
	for {
		c.mu.Lock()
		c.status.Attempts++
		c.syncedAt = time.Time{}
		c.mu.Unlock()
		err := c.session(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c.mu.Lock()
		c.status.Connected = false
		if err != nil {
			c.status.LastError = err.Error()
		}
		synced := c.syncedAt
		c.mu.Unlock()
		c.log.Warn("truenas session ended", "err", err)
		// Stable means the session stayed synced for StableAfter, so a
		// login that hangs does not count.
		if !synced.IsZero() && time.Since(synced) >= c.cfg.StableAfter && !errors.Is(err, ErrAuth) {
			delay = c.cfg.BackoffInitial
		}
		wait := backoffWait(delay, c.cfg.BackoffMax, rand.Float64())
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		delay = nextDelay(delay, c.cfg.BackoffMax)
	}
}

// backoffWait is the jittered wait before a reconnect: frac in [0,1) picks a
// point between 50% and 100% of delay, with delay capped at max first.
func backoffWait(delay, max time.Duration, frac float64) time.Duration {
	if delay > max {
		delay = max
	}
	frac = min(max64(frac, 0), 1)
	half := delay / 2
	return half + time.Duration(frac*float64(delay-half))
}

func max64(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

// nextDelay doubles delay up to max.
func nextDelay(delay, max time.Duration) time.Duration { return min(delay*2, max) }

func (c *Client) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		// The chain is not checked: the leaf is pinned instead (design §4).
		// VerifyConnection below makes this a hard check, not a skip.
		InsecureSkipVerify: true, //nolint:gosec
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("truenas: no server certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(sum[:], c.pin) != 1 {
				return errors.New("truenas: certificate fingerprint does not match the pin")
			}
			return nil
		},
	}
}

// session runs one connection from dial to loss.
func (c *Client) session(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: c.tlsConfig(), ForceAttemptHTTP2: false}}
	defer hc.CloseIdleConnections()
	dctx, dcancel := context.WithTimeout(ctx, c.cfg.RequestTimeout)
	conn, _, err := websocket.Dial(dctx, c.cfg.URL, &websocket.DialOptions{HTTPClient: hc})
	dcancel()
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.CloseNow()
	conn.SetReadLimit(c.cfg.MaxFrameBytes)

	readErr := make(chan error, 1)
	c.mu.Lock()
	c.sess++
	sid := c.sess
	c.mu.Unlock()
	go func() { readErr <- c.readLoop(ctx, conn) }()
	defer func() {
		c.mu.Lock()
		c.sess++ // a setup still running for this session can no longer commit
		c.conn = nil
		c.endSubsLocked(ErrNotConnected)
		for id, ch := range c.pending {
			close(ch)
			delete(c.pending, id)
		}
		c.mu.Unlock()
	}()

	setup := make(chan error, 1)
	go func() { setup <- c.setup(ctx, conn, sid) }()
	select {
	case err := <-setup:
		if err != nil {
			return err
		}
	case err := <-readErr:
		return err
	}

	ping := time.NewTicker(c.cfg.PingInterval)
	defer ping.Stop()
	pingFail := make(chan error, 1)
	for {
		select {
		case err := <-readErr:
			return err
		case <-ctx.Done():
			conn.Close(websocket.StatusNormalClosure, "")
			return ctx.Err()
		case <-ping.C:
			go func() {
				pctx, pc := context.WithTimeout(ctx, c.cfg.RequestTimeout)
				defer pc()
				if err := conn.Ping(pctx); err != nil {
					select {
					case pingFail <- fmt.Errorf("ping: %w", err):
					default:
					}
					return
				}
				c.touchSync(sid)
			}()
		case err := <-pingFail:
			return err
		}
	}
}

var errStaleSession = errors.New("truenas: session ended during setup")

// setup logs in, subscribes, and resyncs.
func (c *Client) setup(ctx context.Context, conn *websocket.Conn, sid uint64) error {
	var login struct {
		ResponseType string `json:"response_type"`
	}
	err := c.callOn(ctx, conn, "auth.login_ex", []any{map[string]string{
		"mechanism": "API_KEY_PLAIN",
		"username":  c.cfg.Username,
		"api_key":   c.cfg.APIKey,
	}}, &login)
	if err != nil {
		var re *RPCError
		if errors.As(err, &re) {
			return fmt.Errorf("%w: %s", ErrAuth, re.Message)
		}
		return fmt.Errorf("login: %w", err)
	}
	if login.ResponseType != "SUCCESS" {
		c.mu.Lock()
		c.status.LoginFails++
		c.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrAuth, login.ResponseType)
	}
	c.mu.Lock()
	if c.sess != sid {
		c.mu.Unlock()
		return errStaleSession
	}
	c.status.LoginFails = 0
	c.buffer, c.resyncng = nil, true
	c.conn = conn // RPC is usable only once logged in
	c.mu.Unlock()

	// Subscribe before listing, so nothing falls in the gap; events that
	// arrive during the list are replayed over it.
	if err := c.callOn(ctx, conn, "core.subscribe", []any{"alert.list"}, nil); err != nil {
		return fmt.Errorf("subscribe: %w", err)
	}
	// The standing job subscription (D34). A failure is not fatal: waiters
	// fall back to polling.
	if err := c.callOn(ctx, conn, "core.subscribe", []any{SourceJobs}, nil); err != nil {
		var re *RPCError
		if !errors.As(err, &re) {
			return fmt.Errorf("subscribe jobs: %w", err)
		}
		c.log.Warn("core.get_jobs subscription failed; job waits fall back to polling", "err", err)
	}
	var list []Alert
	if err := c.callOn(ctx, conn, "alert.list", []any{}, &list); err != nil {
		return fmt.Errorf("alert.list: %w", err)
	}
	c.mu.Lock()
	if c.sess != sid {
		c.mu.Unlock()
		return errStaleSession
	}
	c.alerts = make(map[string]Alert, len(list))
	for _, a := range list {
		c.alerts[a.Ident()] = a
	}
	buffered := c.buffer
	c.buffer, c.resyncng = nil, false
	for _, ev := range buffered {
		c.applyLocked(ev)
	}
	c.synced = true
	c.gen++
	c.status.Connected = true
	c.status.LastError = ""
	c.status.LastSync = time.Now()
	c.syncedAt = c.status.LastSync
	c.mu.Unlock()
	c.emit(Event{Kind: EventResync})
	return nil
}

// touchSync marks the mirror confirmed current now, if session sid is still
// the live, synced one.
func (c *Client) touchSync(sid uint64) {
	c.mu.Lock()
	if c.sess == sid && c.synced && c.status.Connected {
		c.status.LastSync = time.Now()
	}
	c.mu.Unlock()
}

// applyLocked applies an incremental event to the mirror.
func (c *Client) applyLocked(ev Event) {
	switch ev.Kind {
	case EventAdded, EventChanged:
		if ev.Alert != nil {
			c.alerts[ev.ID] = *ev.Alert
		}
	case EventRemoved:
		delete(c.alerts, ev.ID)
	}
}

func (c *Client) emit(ev Event) {
	select {
	case c.events <- ev:
	default:
		c.dropped.Add(1)
	}
}

// call sends a request and decodes the result into out (nil to discard).
func (c *Client) call(ctx context.Context, method string, params any, out any) error {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return ErrNotConnected
	}
	return c.callOn(ctx, conn, method, params, out)
}

// callOn is call on an explicit connection (setup uses it before conn is
// published).
func (c *Client) callOn(ctx context.Context, conn *websocket.Conn, method string, params any, out any) error {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.RequestTimeout)
	defer cancel()
	id := c.nextID.Add(1)
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if err != nil {
		return err
	}
	ch := make(chan frame, 1)
	c.mu.Lock()
	c.pending[id] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}()
	if err := conn.Write(ctx, websocket.MessageText, body); err != nil {
		if ctx.Err() == nil {
			return fmt.Errorf("write %s: %w: %w", method, ErrLinkDropped, ErrNotConnected)
		}
		return fmt.Errorf("write %s: %w", method, err)
	}
	select {
	case f, ok := <-ch:
		if !ok {
			return fmt.Errorf("%s: %w: %w", method, ErrLinkDropped, ErrNotConnected)
		}
		if f.Err != nil {
			return f.Err
		}
		if out != nil {
			if err := json.Unmarshal(f.Result, out); err != nil {
				return fmt.Errorf("%s: decode result: %w", method, err)
			}
		}
		return nil
	case <-ctx.Done():
		return fmt.Errorf("%s: %w", method, ctx.Err())
	}
}

// readLoop dispatches frames until the connection fails. A frame that does
// not decode ends the session: the mirror's consistency can't be trusted
// after that, and the reconnect resyncs.
func (c *Client) readLoop(ctx context.Context, conn *websocket.Conn) error {
	for {
		typ, data, err := conn.Read(ctx)
		if err != nil {
			return fmt.Errorf("read: %w", err)
		}
		if typ != websocket.MessageText {
			return errors.New("truenas: binary frame")
		}
		f, err := decodeFrame(data)
		if err != nil {
			conn.Close(websocket.StatusUnsupportedData, "bad frame")
			return err
		}
		if f.Ignored {
			c.log.Warn("ignoring unanswerable frame", "method", f.Method, "err", f.Err)
			continue
		}
		if f.IsResponse {
			c.mu.Lock()
			ch := c.pending[f.ID]
			delete(c.pending, f.ID)
			c.mu.Unlock()
			if ch != nil {
				ch <- f
			}
			continue
		}
		if f.Method == "notify_unsubscribed" {
			c.handleUnsubscribed(f.Params)
			continue
		}
		if f.Method == "collection_update" {
			var u collectionUpdate
			if json.Unmarshal(f.Params, &u) == nil && u.Collection == SourceJobs {
				c.handleJobEvent(u)
				continue
			}
			if c.dispatchSource(f.Params) {
				continue
			}
			if err := c.handleUpdate(f.Params); err != nil {
				conn.Close(websocket.StatusPolicyViolation, "unusable alert event")
				return err
			}
		}
	}
}

// handleUpdate applies one collection_update. An alert.list event that
// cannot be applied (undecodable, no id, no fields for added/changed, or an
// overflowing resync buffer) returns an error: the session is dropped and the
// reconnect resyncs, rather than letting the mirror drift silently.
func (c *Client) handleUpdate(params json.RawMessage) error {
	var u collectionUpdate
	if err := json.Unmarshal(params, &u); err != nil {
		return fmt.Errorf("truenas: undecodable collection_update: %w", err)
	}
	if u.Collection != "alert.list" {
		return nil
	}
	kind := u.kind()
	if kind == 0 {
		return errors.New("truenas: alert.list event of unknown kind")
	}
	ev := Event{Kind: kind, ID: u.idString()}
	if len(u.Fields) > 0 && string(u.Fields) != "null" {
		var a Alert
		if err := json.Unmarshal(u.Fields, &a); err != nil {
			return fmt.Errorf("truenas: undecodable alert event: %w", err)
		}
		ev.Alert = &a
		if ev.ID == "" {
			ev.ID = a.Ident()
		}
	}
	if ev.ID == "" || (kind != EventRemoved && ev.Alert == nil) {
		return errors.New("truenas: alert.list event without usable id or fields")
	}
	c.mu.Lock()
	if c.resyncng {
		if len(c.buffer) >= maxResyncBuffer {
			c.mu.Unlock()
			return errors.New("truenas: resync buffer overflow")
		}
		c.buffer = append(c.buffer, ev)
		c.mu.Unlock()
		return nil
	}
	c.applyLocked(ev)
	c.gen++
	if c.synced && c.status.Connected {
		c.status.LastSync = time.Now()
	}
	c.mu.Unlock()
	c.emit(ev)
	return nil
}

// errNoFingerprint is the reason reported while no pin is configured.
const errNoFingerprint = "NAS certificate fingerprint is not configured (TRUENAS_MCP_NAS_FINGERPRINT)"

// probeLoop is Run without a pin: it never logs in. It reads the NAS
// certificate, logs its fingerprint at WARN, and retries every ProbeInterval.
// It never trusts or stores what it reads.
func (c *Client) probeLoop(ctx context.Context) error {
	c.mu.Lock()
	c.status.LastError = errNoFingerprint
	c.mu.Unlock()
	for {
		c.mu.Lock()
		c.status.Attempts++
		c.mu.Unlock()
		c.probeOnce(ctx)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(c.cfg.ProbeInterval):
		}
	}
}

// probeOnce does one TLS handshake and logs the peer certificate. No
// application data is sent: the handshake is closed right after it.
func (c *Client) probeOnce(ctx context.Context) {
	u, err := url.Parse(c.cfg.URL)
	if err != nil || u.Hostname() == "" {
		c.log.Warn("NAS certificate read failed", "err", "bad NAS URL")
		return
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	dctx, cancel := context.WithTimeout(ctx, c.cfg.RequestTimeout)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: u.Hostname(),
		// Skipping verification is safe ONLY here: the connection carries no
		// credentials or requests, and the certificate it yields is shown to
		// the owner to check, never trusted or stored (design §4, D25).
		InsecureSkipVerify: true, //nolint:gosec
	}}
	nc, err := d.DialContext(dctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		c.log.Warn("NAS certificate read failed", "err", err)
		return
	}
	defer nc.Close()
	certs := nc.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		c.log.Warn("NAS certificate read failed", "err", "no server certificate")
		return
	}
	sum := sha256.Sum256(certs[0].Raw)
	hexs := strings.ToUpper(hex.EncodeToString(sum[:]))
	parts := make([]string, 0, len(sum))
	for i := 0; i < len(hexs); i += 2 {
		parts = append(parts, hexs[i:i+2])
	}
	c.log.Warn("NAS certificate SHA-256 is "+strings.Join(parts, ":")+" — verify it, then set TRUENAS_MCP_NAS_FINGERPRINT",
		"subject", certs[0].Subject.String(), "expires", certs[0].NotAfter.UTC().Format(time.RFC3339))
}
