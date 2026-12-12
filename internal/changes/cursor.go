package changes

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
)

// ErrBadCursor means the cursor is malformed or its signature is wrong.
var ErrBadCursor = errors.New("changes: invalid cursor")

const (
	cursorVersion = 1
	cursorBody    = 1 + 8 + 8 // version, epoch, seq
)

// encodeCursor signs (epoch, seq): base64url(version|epoch|seq|HMAC-SHA256).
func encodeCursor(key []byte, epoch, seq uint64) string {
	b := make([]byte, cursorBody, cursorBody+sha256.Size)
	b[0] = cursorVersion
	binary.BigEndian.PutUint64(b[1:], epoch)
	binary.BigEndian.PutUint64(b[9:], seq)
	m := hmac.New(sha256.New, key)
	m.Write(b)
	return base64.RawURLEncoding.EncodeToString(m.Sum(b))
}

// decodeCursor verifies the signature. It never panics on any input.
func decodeCursor(key []byte, s string) (epoch, seq uint64, err error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != cursorBody+sha256.Size || b[0] != cursorVersion {
		return 0, 0, ErrBadCursor
	}
	m := hmac.New(sha256.New, key)
	m.Write(b[:cursorBody])
	if !hmac.Equal(m.Sum(nil), b[cursorBody:]) {
		return 0, 0, ErrBadCursor
	}
	return binary.BigEndian.Uint64(b[1:]), binary.BigEndian.Uint64(b[9:]), nil
}
