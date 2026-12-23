package config

import (
	"bytes"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func files(m map[string]string) func(string) ([]byte, error) {
	return func(p string) ([]byte, error) {
		if v, ok := m[p]; ok {
			return []byte(v + "\n"), nil
		}
		return nil, errors.New("no such file")
	}
}

type info struct{ mode fs.FileMode }

func (i info) Name() string       { return "f" }
func (i info) Size() int64        { return 1 }
func (i info) Mode() fs.FileMode  { return i.mode }
func (i info) ModTime() time.Time { return time.Time{} }
func (i info) IsDir() bool        { return i.mode.IsDir() }
func (i info) Sys() any           { return nil }

func statMode(m fs.FileMode) func(string) (fs.FileInfo, error) {
	return func(string) (fs.FileInfo, error) { return info{m}, nil }
}

var stat600 = statMode(0o600)

func base() map[string]string {
	return map[string]string{
		EnvPublicURL: "https://mcp.example.net/", EnvNASURL: "wss://192.0.2.8/api/current",
		EnvNASFingerprint: strings.Repeat("ab", 32), EnvNASKeyFile: "/k/api", EnvCursorKeyFile: "/k/cursor", EnvSessionKeyFile: "/k/session",
	}
}

var secrets = map[string]string{"/k/api": "1-key", "/k/cursor": strings.Repeat("c", 16), "/k/session": strings.Repeat("s", 32)}

func TestLoadDefaultsAndDerived(t *testing.T) {
	c, err := Load(nil, env(base()), files(secrets), stat600)
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":8080" || c.NASUser != "truenas-mcp" || c.AppUpdates || c.DataDir != "/data" || c.PollInterval.String() != "1m0s" {
		t.Errorf("defaults: %+v", c)
	}
	if c.Issuer() != "https://mcp.example.net" || c.Resource() != "https://mcp.example.net/mcp" {
		t.Errorf("issuer/resource: %s %s", c.Issuer(), c.Resource())
	}
	if c.NASAPIKey != "1-key" {
		t.Errorf("key not trimmed: %q", c.NASAPIKey)
	}
}

func TestLoadAppUpdates(t *testing.T) {
	m := base()
	m[EnvAppUpdates] = "true"
	c, err := Load(nil, env(m), files(secrets), stat600)
	if err != nil || !c.AppUpdates {
		t.Fatalf("AppUpdates = %v, err %v", c.AppUpdates, err)
	}
}

func TestLoadErrors(t *testing.T) {
	cases := map[string]func(map[string]string){
		"missing public url": func(m map[string]string) { delete(m, EnvPublicURL) },
		"http public url":    func(m map[string]string) { m[EnvPublicURL] = "http://mcp.example.net" },
		"path in public url": func(m map[string]string) { m[EnvPublicURL] = "https://mcp.example.net/x" },
		"bad app updates":    func(m map[string]string) { m[EnvAppUpdates] = "yes" },
		"ws not wss":         func(m map[string]string) { m[EnvNASURL] = "ws://192.0.2.8/api/current" },
		"bad fingerprint":    func(m map[string]string) { m[EnvNASFingerprint] = "aa:bb" },
		"no api key":         func(m map[string]string) { delete(m, EnvNASKeyFile) },
		"missing key file":   func(m map[string]string) { m[EnvNASKeyFile] = "/nope" },
		"short cursor key":   func(m map[string]string) { m[EnvCursorKeyFile] = "/k/short" },
		"header w/o cidrs":   func(m map[string]string) { m[EnvProxyHeader] = "X-Forwarded-For" },
		"bad cidr":           func(m map[string]string) { m[EnvProxyCIDRs] = "nonsense" },
		"bad poll":           func(m map[string]string) { m[EnvPollInterval] = "0s" },
		"bad log level":      func(m map[string]string) { m[EnvLogLevel] = "loud" },
	}
	for name, mod := range cases {
		m := base()
		mod(m)
		f := map[string]string{"/k/short": "abc"}
		for k, v := range secrets {
			f[k] = v
		}
		if _, err := Load(nil, env(m), files(f), stat600); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestDevInsecureOwnerLoopbackOnly(t *testing.T) {
	for addr, ok := range map[string]bool{"127.0.0.1:8080": true, "[::1]:8080": true, ":8080": false, "0.0.0.0:8080": false, "192.0.2.8:8080": false, "localhost:8080": false} {
		_, err := Load([]string{"--dev-insecure-owner", "--listen", addr}, env(base()), files(secrets), stat600)
		if (err == nil) != ok {
			t.Errorf("%s: err=%v, want ok=%v", addr, err, ok)
		}
	}
}

func TestHealthcheckNeedsNoConfig(t *testing.T) {
	c, err := Load([]string{"healthcheck"}, env(map[string]string{EnvListen: ":9000"}), nil, nil)
	if err != nil || !c.Healthcheck || c.Listen != ":9000" {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestSecretsNeverInErrors(t *testing.T) {
	_, err := Load(nil, env(base()), files(map[string]string{"/k/api": "1-key", "/k/cursor": "short", "/k/session": strings.Repeat("s", 32)}), stat600)
	if err == nil || strings.Contains(err.Error(), "short") && !strings.Contains(err.Error(), "at least") {
		t.Fatalf("err = %v", err)
	}
}

func TestSecretFileModes(t *testing.T) {
	for name, c := range map[string]struct {
		mode fs.FileMode
		ok   bool
		warn bool
	}{
		"0600": {0o600, true, false}, "0440 root-owned": {0o440, true, false}, "0444": {0o444, true, true},
		"group-writable": {0o660, false, false}, "world-writable": {0o602, false, false},
		"directory": {fs.ModeDir | 0o700, false, false}, "symlink-ish": {fs.ModeSymlink | 0o600, false, false},
	} {
		cfg, err := Load(nil, env(base()), files(secrets), statMode(c.mode))
		if (err == nil) != c.ok || (len(cfg.Warnings) > 0) != c.warn {
			t.Errorf("%s: err=%v warnings=%v", name, err, cfg.Warnings)
		}
	}
}

func TestKeyTrimsOneNewlineOnly(t *testing.T) {
	f := map[string]string{"/k/api": " 1-key ", "/k/cursor": strings.Repeat("c", 16), "/k/session": strings.Repeat("s", 32)}
	c, err := Load(nil, env(base()), files(f), stat600) // files() appends one "\n"
	if err != nil || c.NASAPIKey != " 1-key " {
		t.Fatalf("%q %v", c.NASAPIKey, err)
	}
}

// withData returns an env with no key files and the data dir set.
func withData(t *testing.T) (map[string]string, string) {
	t.Helper()
	dir := t.TempDir()
	m := base()
	delete(m, EnvCursorKeyFile)
	delete(m, EnvSessionKeyFile)
	m[EnvDataDir] = dir
	return m, dir
}

func TestInternalKeysGeneratedThenReused(t *testing.T) {
	m, dir := withData(t)
	c1, err := Load(nil, env(m), files(secrets), stat600)
	if err != nil {
		t.Fatal(err)
	}
	if len(c1.CursorKey) != 32 || len(c1.SessionKey) != 48 {
		t.Fatalf("sizes %d %d", len(c1.CursorKey), len(c1.SessionKey))
	}
	for _, n := range []string{"cursor_key", "session_key"} {
		fi, err := os.Stat(filepath.Join(dir, n))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", n, fi, err)
		}
	}
	if es, _ := filepath.Glob(filepath.Join(dir, ".*.tmp*")); len(es) != 0 {
		t.Fatalf("temp files left: %v", es)
	}
	c2, err := Load(nil, env(m), files(secrets), stat600)
	if err != nil || string(c2.CursorKey) != string(c1.CursorKey) || string(c2.SessionKey) != string(c1.SessionKey) {
		t.Fatalf("second run did not reuse: %v", err)
	}
}

func TestInternalKeyBadFileRefused(t *testing.T) {
	m, dir := withData(t)
	p := filepath.Join(dir, "cursor_key")
	if err := os.WriteFile(p, []byte(strings.Repeat("k", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p, 0o666) // WriteFile is subject to umask
	if _, err := Load(nil, env(m), files(secrets), stat600); err == nil || !strings.Contains(err.Error(), "world-writable") {
		t.Fatalf("world-writable accepted: %v", err)
	}
	os.Chmod(p, 0o600)
	os.WriteFile(p, []byte("short"), 0o600)
	if _, err := Load(nil, env(m), files(secrets), stat600); err == nil || !strings.Contains(err.Error(), "shorter") {
		t.Fatalf("short key accepted: %v", err)
	}
}

func TestInternalKeyOwnerMismatchRefused(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadOrCreateKey(dir, "k", 32, 16); err != nil {
		t.Fatal(err)
	}
	old := getuid
	getuid = func() int { return os.Getuid() + 1 }
	defer func() { getuid = old }()
	if _, err := LoadOrCreateKey(dir, "k", 32, 16); err == nil || !strings.Contains(err.Error(), "owned by") {
		t.Fatalf("owner mismatch accepted: %v", err)
	}
}

func TestInternalKeyGroupReadableWarnedNotRefused(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "k")
	os.WriteFile(p, []byte(strings.Repeat("k", 32)), 0o600)
	os.Chmod(p, 0o640)
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(old)
	for range 2 {
		if b, err := LoadOrCreateKey(dir, "k", 32, 16); err != nil || len(b) != 32 {
			t.Fatalf("group-readable refused: %v", err)
		}
	}
	if n := strings.Count(buf.String(), "level=WARN"); n != 1 || !strings.Contains(buf.String(), p) || !strings.Contains(buf.String(), "0640") {
		t.Fatalf("want one warning naming path and mode, got %q", buf.String())
	}
}

func TestExplicitKeyFileWins(t *testing.T) {
	m, dir := withData(t)
	m[EnvCursorKeyFile] = "/k/cursor"
	m[EnvSessionKeyFile] = "/k/session"
	c, err := Load(nil, env(m), files(secrets), stat600)
	if err != nil || string(c.CursorKey) != secrets["/k/cursor"] {
		t.Fatalf("%v", err)
	}
	if es, _ := os.ReadDir(dir); len(es) != 0 {
		t.Fatalf("generated keys despite explicit files: %v", es)
	}
}

func TestNASKeyPrecedenceAndEnvCleared(t *testing.T) {
	m := base()
	delete(m, EnvNASKeyFile)
	m[EnvNASKey] = "env-key"
	t.Setenv(EnvNASKey, "env-key")
	c, err := Load(nil, env(m), files(secrets), stat600)
	if err != nil || c.NASAPIKey != "env-key" || len(c.Warnings) != 0 {
		t.Fatalf("env only: %q %v %v", c.NASAPIKey, c.Warnings, err)
	}
	if _, ok := os.LookupEnv(EnvNASKey); ok {
		t.Error("API key still in the process environment")
	}
	m[EnvNASKeyFile] = "/k/api"
	c, err = Load(nil, env(m), files(secrets), stat600)
	if err != nil || c.NASAPIKey != "1-key" || len(c.Warnings) != 1 || strings.Contains(c.Warnings[0], "env-key") {
		t.Fatalf("both: %q %v %v", c.NASAPIKey, c.Warnings, err)
	}
}

func TestEmptyFingerprintAllowed(t *testing.T) {
	m := base()
	delete(m, EnvNASFingerprint)
	if _, err := Load(nil, env(m), files(secrets), stat600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadAppLogs(t *testing.T) {
	m := base()
	if c, err := Load(nil, env(m), files(secrets), stat600); err != nil || c.AppLogs || c.SelfApp != "" {
		t.Fatalf("default: %+v %v", c, err)
	}
	m[EnvAppLogs], m[EnvSelfApp] = "true", " mcp "
	if c, err := Load(nil, env(m), files(secrets), stat600); err != nil || !c.AppLogs || c.SelfApp != "mcp" {
		t.Fatalf("on: %+v %v", c, err)
	}
	m[EnvAppLogs] = "yes"
	if _, err := Load(nil, env(m), files(secrets), stat600); err == nil {
		t.Fatal("bad value accepted")
	}
}

func TestLoadAppControl(t *testing.T) {
	m := base()
	if c, err := Load(nil, env(m), files(secrets), stat600); err != nil || c.AppControl {
		t.Fatalf("default: %+v %v", c, err)
	}
	m[EnvAppControl] = "true"
	if c, err := Load(nil, env(m), files(secrets), stat600); err != nil || !c.AppControl {
		t.Fatalf("on: %+v %v", c, err)
	}
	m[EnvAppControl] = "yes"
	if _, err := Load(nil, env(m), files(secrets), stat600); err == nil {
		t.Fatal("bad value accepted")
	}
}

func TestLoadConcurrency(t *testing.T) {
	m := base()
	if c, err := Load(nil, env(m), files(secrets), stat600); err != nil || c.UpdateConcurrency != 3 || c.ControlConcurrency != 8 {
		t.Fatalf("defaults: %+v %v", c, err)
	}
	m[EnvUpdateConc], m[EnvControlConc] = " 1 ", "16"
	if c, err := Load(nil, env(m), files(secrets), stat600); err != nil || c.UpdateConcurrency != 1 || c.ControlConcurrency != 16 {
		t.Fatalf("set: %+v %v", c, err)
	}
	for _, bad := range []string{"0", "17", "-1", "many", "2.5"} {
		for _, name := range []string{EnvUpdateConc, EnvControlConc} {
			m := base()
			m[name] = bad
			if _, err := Load(nil, env(m), files(secrets), stat600); err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s=%q: err %v", name, bad, err)
			}
		}
	}
}

func TestLoadSystemLogs(t *testing.T) {
	m := base()
	if c, err := Load(nil, env(m), files(secrets), stat600); err != nil || c.SystemLogs || c.HostLogDir != "/host/log" || c.TZ != "" {
		t.Fatalf("default: %+v %v", c, err)
	}
	m[EnvSystemLogs], m[EnvHostLogDir], m["TZ"] = "true", "/mnt/log/", "America/New_York"
	if c, err := Load(nil, env(m), files(secrets), stat600); err != nil || !c.SystemLogs || c.HostLogDir != "/mnt/log" || c.TZ != "America/New_York" {
		t.Fatalf("on: %+v %v", c, err)
	}
	m[EnvSystemLogs] = "yes"
	if _, err := Load(nil, env(m), files(secrets), stat600); err == nil {
		t.Fatal("bad value accepted")
	}
}

func TestLoadVMFlags(t *testing.T) {
	m := base()
	if c, err := Load(nil, env(m), files(secrets), stat600); err != nil || c.VMControl || c.VMManage {
		t.Fatalf("default: %+v %v", c, err)
	}
	m[EnvVMControl] = "true"
	if c, err := Load(nil, env(m), files(secrets), stat600); err != nil || !c.VMControl || c.VMManage {
		t.Fatalf("control: %+v %v", c, err)
	}
	m[EnvVMManage] = "true"
	if c, err := Load(nil, env(m), files(secrets), stat600); err != nil || !c.VMControl || !c.VMManage {
		t.Fatalf("both: %+v %v", c, err)
	}
	m[EnvVMManage] = "yes"
	if _, err := Load(nil, env(m), files(secrets), stat600); err == nil {
		t.Fatal("bad value accepted")
	}
}
