package config

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// getuid is replaceable in tests.
var getuid = os.Getuid

// warnedKeys makes the loose-mode warning once per path per process.
var warnedKeys sync.Map

// LoadOrCreateKey returns the key stored at <dir>/<name>. If the file does not
// exist it is created once with size random bytes (crypto/rand), mode 0600,
// written to a temporary file and linked into place, so a concurrent start
// never sees a partial key and never overwrites one (design §7, D25). An
// existing file that is not a regular file, not owned by the process uid,
// world-writable, or shorter than min is refused; group- or world-readable
// only logs a warning, because ACL inheritance on TrueNAS datasets made with
// the Apps preset can set group bits on files the app creates. Nothing assumes a particular uid: the file is
// created by, and owned by, the running process.
func LoadOrCreateKey(dir, name string, size, min int) ([]byte, error) {
	path := filepath.Join(dir, name)
	if b, err := readKey(path, min); !errors.Is(err, fs.ErrNotExist) {
		return b, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key := make([]byte, size)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate %s: %w", name, err)
	}
	tmp, err := os.OpenFile(filepath.Join(dir, "."+name+".tmp"+randSuffix()), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	_, werr := tmp.Write(key)
	if werr == nil {
		werr = tmp.Sync()
	}
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return nil, fmt.Errorf("write %s: %w", name, werr)
	}
	// Link fails if the file exists: the first starter wins, the loser reads.
	// Some ACL inheritance ignores the open mode, so set it explicitly.
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return nil, fmt.Errorf("chmod %s: %w", name, err)
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return readKey(path, min)
		}
		return nil, fmt.Errorf("create %s: %w", name, err)
	}
	return key, nil
}

func randSuffix() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}

func readKey(path string, min int) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != getuid() {
		return nil, fmt.Errorf("%s is owned by uid %d, not the process uid %d; delete it to regenerate", path, st.Uid, getuid())
	}
	if fi.Mode().Perm()&0o002 != 0 {
		return nil, fmt.Errorf("%s is world-writable (mode %04o); chmod 600 it or delete it to regenerate", path, fi.Mode().Perm())
	}
	if fi.Mode().Perm()&0o044 != 0 {
		if _, seen := warnedKeys.LoadOrStore(path, true); !seen {
			slog.Warn("key file is group- or world-readable; continuing (ACL-inherited modes are expected on Apps datasets)",
				"path", path, "mode", fmt.Sprintf("%04o", fi.Mode().Perm()))
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) < min {
		return nil, fmt.Errorf("%s is shorter than %d bytes; delete it to regenerate", path, min)
	}
	return b, nil
}
