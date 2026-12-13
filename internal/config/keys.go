package config

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// LoadOrCreateKey returns the key stored at <dir>/<name>. If the file does not
// exist it is created once with size random bytes (crypto/rand), mode 0600,
// written to a temporary file and linked into place, so a concurrent start
// never sees a partial key and never overwrites one (design §7, D25). An
// existing file that is group- or world-accessible, not a regular file, or
// shorter than min is refused. Nothing assumes a particular uid: the file is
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
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is group- or world-accessible (mode %04o); chmod 600 it or delete it to regenerate", path, fi.Mode().Perm())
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
