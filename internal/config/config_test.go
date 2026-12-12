package config

import (
	"errors"
	"strings"
	"testing"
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

func base() map[string]string {
	return map[string]string{
		EnvPublicURL: "https://mcp.example.net/", EnvNASURL: "wss://192.0.2.8/api/current",
		EnvNASFingerprint: "aa:bb", EnvNASKeyFile: "/k/api", EnvCursorKeyFile: "/k/cursor", EnvSessionKeyFile: "/k/session",
	}
}

var secrets = map[string]string{"/k/api": "1-key", "/k/cursor": strings.Repeat("c", 16), "/k/session": strings.Repeat("s", 32)}

func TestLoadDefaultsAndDerived(t *testing.T) {
	c, err := Load(nil, env(base()), files(secrets))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":8080" || c.NASUser != "mcp-reader" || c.DataDir != "/data" || c.PollInterval.String() != "1m0s" {
		t.Errorf("defaults: %+v", c)
	}
	if c.Issuer() != "https://mcp.example.net" || c.Resource() != "https://mcp.example.net/mcp" {
		t.Errorf("issuer/resource: %s %s", c.Issuer(), c.Resource())
	}
	if c.NASAPIKey != "1-key" {
		t.Errorf("key not trimmed: %q", c.NASAPIKey)
	}
}

func TestLoadErrors(t *testing.T) {
	cases := map[string]func(map[string]string){
		"missing public url": func(m map[string]string) { delete(m, EnvPublicURL) },
		"http public url":    func(m map[string]string) { m[EnvPublicURL] = "http://mcp.example.net" },
		"path in public url": func(m map[string]string) { m[EnvPublicURL] = "https://mcp.example.net/x" },
		"ws not wss":         func(m map[string]string) { m[EnvNASURL] = "ws://192.0.2.8/api/current" },
		"no fingerprint":     func(m map[string]string) { delete(m, EnvNASFingerprint) },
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
		if _, err := Load(nil, env(m), files(f)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestDevInsecureOwnerLoopbackOnly(t *testing.T) {
	for addr, ok := range map[string]bool{"127.0.0.1:8080": true, "[::1]:8080": true, ":8080": false, "0.0.0.0:8080": false, "192.0.2.8:8080": false, "localhost:8080": false} {
		_, err := Load([]string{"--dev-insecure-owner", "--listen", addr}, env(base()), files(secrets))
		if (err == nil) != ok {
			t.Errorf("%s: err=%v, want ok=%v", addr, err, ok)
		}
	}
}

func TestHealthcheckNeedsNoConfig(t *testing.T) {
	c, err := Load([]string{"healthcheck"}, env(map[string]string{EnvListen: ":9000"}), nil)
	if err != nil || !c.Healthcheck || c.Listen != ":9000" {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestSecretsNeverInErrors(t *testing.T) {
	_, err := Load(nil, env(base()), files(map[string]string{"/k/api": "1-key", "/k/cursor": "short", "/k/session": strings.Repeat("s", 32)}))
	if err == nil || strings.Contains(err.Error(), "short") && !strings.Contains(err.Error(), "at least") {
		t.Fatalf("err = %v", err)
	}
}
