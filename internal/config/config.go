// Package config reads the server's settings from environment variables and
// flags (design §7). Secrets come from files; the one exception is the NAS
// API key, which may also be an environment value (D25). The internal keys
// are generated into the data directory when no file is configured. There are no defaults that name a real host, address or credential.
package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/corytron/truenas-remote-mcp/internal/truenas"
)

// Environment variable names.
const (
	EnvListen         = "TRUENAS_MCP_LISTEN"               // default :8080
	EnvPublicURL      = "TRUENAS_MCP_PUBLIC_URL"           // required: https origin, e.g. https://mcp.example.net
	EnvNASURL         = "TRUENAS_MCP_NAS_URL"              // required: wss://<nas>/api/current
	EnvNASUser        = "TRUENAS_MCP_NAS_USER"             // default truenas-mcp (design §4)
	EnvNASKeyFile     = "TRUENAS_MCP_NAS_API_KEY_FILE"     // file holding the API key (or use TRUENAS_MCP_NAS_API_KEY)
	EnvNASKey         = "TRUENAS_MCP_NAS_API_KEY"          // alternative to the file; the file wins; cleared from the environment after reading
	EnvNASFingerprint = "TRUENAS_MCP_NAS_FINGERPRINT"      // optional: SHA-256 of the NAS certificate; empty = show it in the log, do not connect
	EnvDataDir        = "TRUENAS_MCP_DATA_DIR"             // default /data
	EnvCursorKeyFile  = "TRUENAS_MCP_CURSOR_KEY_FILE"      // optional: file, >= 16 bytes; default <data>/cursor_key, generated
	EnvSessionKeyFile = "TRUENAS_MCP_SESSION_KEY_FILE"     // optional: file, >= 32 bytes; default <data>/session_key, generated
	EnvClients        = "TRUENAS_MCP_CLIENT_IDS"           // optional: extra CIMD client_id URLs, comma separated
	EnvProxyHeader    = "TRUENAS_MCP_TRUSTED_PROXY_HEADER" // optional, e.g. X-Forwarded-For
	EnvProxyCIDRs     = "TRUENAS_MCP_TRUSTED_PROXY_CIDRS"  // required with the header, comma separated
	EnvPollInterval   = "TRUENAS_MCP_POLL_INTERVAL"        // default 1m
	EnvLogLevel       = "TRUENAS_MCP_LOG_LEVEL"            // debug|info|warn|error, default info
	EnvAppUpdates     = "TRUENAS_MCP_ENABLE_APP_UPDATES"   // "true" turns on update_app (design §5, D27); default off
	EnvAppControl     = "TRUENAS_MCP_ENABLE_APP_CONTROL"   // "true" turns on control_app (design §5, D32); default off
	EnvAppLogs        = "TRUENAS_MCP_ENABLE_APP_LOGS"      // "true" turns on get_app_logs (design §5, D32); default off
	EnvVMControl      = "TRUENAS_MCP_ENABLE_VM_CONTROL"    // "true" turns on control_vm (design §5, D37); default off
	EnvVMManage       = "TRUENAS_MCP_ENABLE_VM_MANAGE"     // "true" turns on the VM management tools (design §5, D37); default off
	EnvSystemLogs     = "TRUENAS_MCP_ENABLE_SYSTEM_LOGS"   // "true" turns on get_system_logs (design §5, D36); default off
	EnvHostLogDir     = "TRUENAS_MCP_HOST_LOG_DIR"         // read-only mount of the NAS's /var/log; default /host/log (D36)
	EnvUpdateConc     = "TRUENAS_MCP_UPDATE_CONCURRENCY"   // 1-16, default 3: apps updated at once (design §7, D33)
	EnvControlConc    = "TRUENAS_MCP_CONTROL_CONCURRENCY"  // 1-16, default 8: apps started, stopped or redeployed at once (D33)
	EnvSelfApp        = "TRUENAS_MCP_SELF_APP"             // optional: this server's own app name; get_app_logs refuses it (D32)
)

// Config is the validated configuration.
type Config struct {
	Listen         string
	PublicURL      string // https origin, no path: the OAuth issuer
	NASURL         string
	NASUser        string
	NASAPIKey      string
	NASFingerprint string
	DataDir        string
	CursorKey      []byte
	SessionKey     []byte
	ExtraClients   []string
	ProxyHeader    string
	ProxyCIDRs     []netip.Prefix
	PollInterval   time.Duration
	LogLevel       string
	// AppUpdates turns on the update_app tool and the truenas:apps:update
	// scope (D27). Off unless the variable is exactly "true".
	AppUpdates bool
	// AppLogs turns on get_app_logs and the truenas:apps:logs scope (D32).
	AppLogs bool
	// SystemLogs turns on get_system_logs and the truenas:system:logs scope
	// (D36). HostLogDir is where /var/log is mounted; TZ (the standard
	// variable) is the NAS timezone, else the server asks TrueNAS.
	SystemLogs bool
	HostLogDir string
	TZ         string
	// VMControl turns on control_vm and the truenas:vms:control scope; VMManage
	// the VM management tools and truenas:vms:manage (D37). Both need the
	// VM_DEVICE_WRITE role.
	VMControl, VMManage bool
	// AppControl turns on control_app and the truenas:apps:control scope (D32).
	AppControl bool
	// UpdateConcurrency and ControlConcurrency cap the apps updated, and the
	// apps started, stopped or redeployed, at once (D33).
	UpdateConcurrency, ControlConcurrency int
	// SelfApp is the server's own app name, refused by get_app_logs (D32).
	SelfApp string

	// DevInsecureOwner allows starting without the passkey authenticator
	// (#5). It only works when Listen is a loopback address.
	DevInsecureOwner bool
	// Healthcheck is set by the "healthcheck" subcommand.
	Healthcheck bool
	// Warnings are non-fatal findings for the caller to log.
	Warnings []string
}

// DataDirFrom returns the data directory per the environment (offline
// admin commands use it without loading the full configuration).
func DataDirFrom(getenv func(string) string) string {
	return orDefault(getenv(EnvDataDir), "/data")
}

// Issuer is the OAuth issuer (the public origin).
func (c Config) Issuer() string { return c.PublicURL }

// Resource is the exact MCP URL (design §3.1).
func (c Config) Resource() string { return c.PublicURL + "/mcp" }

// Load parses args (without the program name) and getenv. readFile reads
// secret files and stat checks their mode; nil means os.ReadFile and os.Stat.
func Load(args []string, getenv func(string) string, readFile func(string) ([]byte, error), stat func(string) (fs.FileInfo, error)) (Config, error) {
	if readFile == nil {
		readFile = os.ReadFile
	}
	if stat == nil {
		stat = os.Stat
	}
	var c Config
	if len(args) > 0 && args[0] == "healthcheck" {
		c.Healthcheck = true
		c.Listen = orDefault(getenv(EnvListen), ":8080")
		return c, nil
	}
	fs := flag.NewFlagSet("truenas-remote-mcp", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	listen := fs.String("listen", "", "listen address (overrides "+EnvListen+")")
	dev := fs.Bool("dev-insecure-owner", false, "development only: run without the passkey authenticator; loopback only; no DNS-rebinding Host check on the OAuth routes")
	if err := fs.Parse(args); err != nil {
		return c, fmt.Errorf("config: %w", err)
	}
	c.Listen = orDefault(*listen, orDefault(getenv(EnvListen), ":8080"))
	c.DevInsecureOwner = *dev
	c.NASUser = orDefault(getenv(EnvNASUser), "truenas-mcp")
	c.DataDir = orDefault(getenv(EnvDataDir), "/data")
	c.NASURL = getenv(EnvNASURL)
	c.NASFingerprint = getenv(EnvNASFingerprint)
	c.ProxyHeader = getenv(EnvProxyHeader)
	c.LogLevel = strings.ToLower(orDefault(getenv(EnvLogLevel), "info"))
	switch v := strings.ToLower(strings.TrimSpace(getenv(EnvAppUpdates))); v {
	case "", "false":
	case "true":
		c.AppUpdates = true
	default:
		return c, fmt.Errorf("config: %s must be true or false, got %q", EnvAppUpdates, v)
	}

	switch v := strings.ToLower(strings.TrimSpace(getenv(EnvAppLogs))); v {
	case "", "false":
	case "true":
		c.AppLogs = true
	default:
		return c, fmt.Errorf("config: %s must be true or false, got %q", EnvAppLogs, v)
	}
	switch v := strings.ToLower(strings.TrimSpace(getenv(EnvAppControl))); v {
	case "", "false":
	case "true":
		c.AppControl = true
	default:
		return c, fmt.Errorf("config: %s must be true or false, got %q", EnvAppControl, v)
	}
	switch v := strings.ToLower(strings.TrimSpace(getenv(EnvSystemLogs))); v {
	case "", "false":
	case "true":
		c.SystemLogs = true
	default:
		return c, fmt.Errorf("config: %s must be true or false, got %q", EnvSystemLogs, v)
	}
	for _, f := range []struct {
		env string
		dst *bool
	}{{EnvVMControl, &c.VMControl}, {EnvVMManage, &c.VMManage}} {
		switch v := strings.ToLower(strings.TrimSpace(getenv(f.env))); v {
		case "", "false":
		case "true":
			*f.dst = true
		default:
			return c, fmt.Errorf("config: %s must be true or false, got %q", f.env, v)
		}
	}
	c.HostLogDir = strings.TrimRight(orDefault(strings.TrimSpace(getenv(EnvHostLogDir)), "/host/log"), "/")
	c.TZ = strings.TrimSpace(getenv("TZ"))
	c.SelfApp = strings.TrimSpace(getenv(EnvSelfApp))
	var cerr error
	if c.UpdateConcurrency, cerr = concurrency(getenv, EnvUpdateConc, 3); cerr != nil {
		return c, cerr
	}
	if c.ControlConcurrency, cerr = concurrency(getenv, EnvControlConc, 8); cerr != nil {
		return c, cerr
	}

	var errs []error
	req := func(name, v string) {
		if v == "" {
			errs = append(errs, fmt.Errorf("%s is required", name))
		}
	}
	pub := strings.TrimRight(getenv(EnvPublicURL), "/")
	req(EnvPublicURL, pub)
	if pub != "" {
		u, err := url.Parse(pub)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			errs = append(errs, fmt.Errorf("%s must be an https origin without a path", EnvPublicURL))
		}
		c.PublicURL = pub
	}
	req(EnvNASURL, c.NASURL)
	if c.NASURL != "" && !strings.HasPrefix(c.NASURL, "wss://") {
		errs = append(errs, fmt.Errorf("%s must start with wss://", EnvNASURL))
	}
	if c.NASFingerprint != "" {
		if _, err := truenas.ParseFingerprint(c.NASFingerprint); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", EnvNASFingerprint, err))
		}
	}
	// secret reads a secret file. With no path configured it generates (or
	// reuses) <data>/<genName> when genName is set, else the value is required.
	secret := func(env string, min int, genName string, genSize int) []byte {
		p := getenv(env)
		if p == "" && genName != "" {
			b, err := LoadOrCreateKey(c.DataDir, genName, genSize, min)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s unset, internal key: %w", env, err))
			}
			return b
		}
		if p == "" {
			errs = append(errs, fmt.Errorf("%s is required", env))
			return nil
		}
		fi, err := stat(p)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", env, err))
			return nil
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 {
			errs = append(errs, fmt.Errorf("%s: %s must be a regular file that is not group- or world-writable", env, p))
			return nil
		}
		if fi.Mode().Perm()&0o004 != 0 {
			c.Warnings = append(c.Warnings, fmt.Sprintf("secret file %s is world-readable", p))
		}
		b, err := readFile(p)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", env, err))
			return nil
		}
		b = []byte(strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r"))
		if len(b) < min {
			errs = append(errs, fmt.Errorf("%s: secret must be at least %d bytes", env, min))
			return nil
		}
		return b
	}
	// The API key: the file wins over the environment value. The value is
	// removed from the process environment once read, so children and
	// /proc/self/environ readers do not see it. It is never logged.
	envKey := getenv(EnvNASKey)
	if envKey != "" {
		os.Unsetenv(EnvNASKey)
	}
	switch {
	case getenv(EnvNASKeyFile) != "":
		if envKey != "" {
			c.Warnings = append(c.Warnings, EnvNASKey+" and "+EnvNASKeyFile+" are both set; using the file")
		}
		c.NASAPIKey = string(secret(EnvNASKeyFile, 1, "", 0))
	case envKey != "":
		c.NASAPIKey = envKey
	default:
		errs = append(errs, fmt.Errorf("%s or %s is required", EnvNASKey, EnvNASKeyFile))
	}
	c.CursorKey = secret(EnvCursorKeyFile, 16, "cursor_key", 32)
	c.SessionKey = secret(EnvSessionKeyFile, 32, "session_key", 48)
	for _, s := range strings.Split(getenv(EnvClients), ",") {
		if s = strings.TrimSpace(s); s != "" {
			c.ExtraClients = append(c.ExtraClients, s)
		}
	}
	for _, s := range strings.Split(getenv(EnvProxyCIDRs), ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", EnvProxyCIDRs, err))
			continue
		}
		c.ProxyCIDRs = append(c.ProxyCIDRs, p)
	}
	if c.ProxyHeader != "" && len(c.ProxyCIDRs) == 0 {
		errs = append(errs, fmt.Errorf("%s requires %s", EnvProxyHeader, EnvProxyCIDRs))
	}
	c.PollInterval = time.Minute
	if v := getenv(EnvPollInterval); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Second {
			errs = append(errs, fmt.Errorf("%s must be a duration of at least 1s", EnvPollInterval))
		} else {
			c.PollInterval = d
		}
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, fmt.Errorf("%s must be debug, info, warn or error", EnvLogLevel))
	}
	if c.DevInsecureOwner && !IsLoopbackAddr(c.Listen) {
		errs = append(errs, errors.New("--dev-insecure-owner only works with a loopback listen address (127.0.0.1 or [::1] with an explicit host)"))
	}
	return c, errors.Join(errs...)
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// IsLoopbackAddr reports whether a listen address names a loopback IP
// explicitly. ":8080" and "0.0.0.0:8080" are not loopback.
func IsLoopbackAddr(addr string) bool {
	h, _, err := splitHostPort(addr)
	if err != nil || h == "" {
		return false
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.IsLoopback()
}

func splitHostPort(addr string) (string, string, error) { return net.SplitHostPort(addr) }

// concurrency reads a 1-16 setting, def when unset.
func concurrency(getenv func(string) string, name string, def int) (int, error) {
	v := strings.TrimSpace(getenv(name))
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 16 {
		return 0, fmt.Errorf("config: %s must be a number from 1 to 16, got %q", name, v)
	}
	return n, nil
}
