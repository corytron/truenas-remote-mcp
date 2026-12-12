// Package passkeytest is a software WebAuthn authenticator for tests: it
// answers the server's creation and request options the way a browser with a
// platform authenticator would (ES256, "none" attestation, user verified).
package passkeytest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// Authenticator is one virtual credential.
type Authenticator struct {
	RPID, Origin string
	Key          *ecdsa.PrivateKey
	CredID       []byte
	UserHandle   []byte
	Counter      uint32
	// UserVerified controls the UV flag (default true via New).
	UserVerified bool
}

// New returns an authenticator for rpID/origin.
func New(t testing.TB, rpID, origin string) *Authenticator {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	rand.Read(id)
	return &Authenticator{RPID: rpID, Origin: origin, Key: k, CredID: id, UserVerified: true}
}

var b64 = base64.RawURLEncoding

func (a *Authenticator) flags(at bool) byte {
	f := byte(0x01) // UP
	if a.UserVerified {
		f |= 0x04
	}
	if at {
		f |= 0x40
	}
	return f
}

func (a *Authenticator) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": a.Origin, "crossOrigin": false})
	return b
}

// Create answers a CredentialCreation JSON ({"publicKey":{...}}) and returns
// the registration response body for POST .../register/finish.
func (a *Authenticator) Create(t testing.TB, optionsJSON []byte) []byte {
	t.Helper()
	var o struct {
		PublicKey struct {
			Challenge string
			User      struct{ ID string }
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(optionsJSON, &o); err != nil {
		t.Fatal(err)
	}
	a.UserHandle, _ = b64.DecodeString(o.PublicKey.User.ID)
	return a.CreateWithChallenge(t, o.PublicKey.Challenge)
}

// CreateWithChallenge is Create for a known challenge.
func (a *Authenticator) CreateWithChallenge(t testing.TB, challenge string) []byte {
	t.Helper()
	pub, err := a.Key.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		t.Fatal(err)
	}
	x, y := pub[1:33], pub[33:65]
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	if err != nil {
		t.Fatal(err)
	}
	rp := sha256.Sum256([]byte(a.RPID))
	ad := append([]byte{}, rp[:]...)
	ad = append(ad, a.flags(true))
	ad = binary.BigEndian.AppendUint32(ad, a.Counter)
	ad = append(ad, make([]byte, 16)...) // AAGUID
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(a.CredID)))
	ad = append(ad, a.CredID...)
	ad = append(ad, cose...)
	att, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": ad})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"id": b64.EncodeToString(a.CredID), "rawId": b64.EncodeToString(a.CredID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(a.clientData("webauthn.create", challenge)),
			"attestationObject": b64.EncodeToString(att),
		},
	})
	return body
}

// Assert answers a CredentialAssertion JSON and returns the body for
// POST /login/finish. It increments the signature counter first.
func (a *Authenticator) Assert(t testing.TB, optionsJSON []byte) []byte {
	t.Helper()
	var o struct {
		PublicKey struct{ Challenge string } `json:"publicKey"`
	}
	if err := json.Unmarshal(optionsJSON, &o); err != nil {
		t.Fatal(err)
	}
	a.Counter++
	return a.AssertWithChallenge(t, o.PublicKey.Challenge)
}

// AssertWithChallenge signs for a known challenge using the current Counter.
func (a *Authenticator) AssertWithChallenge(t testing.TB, challenge string) []byte {
	t.Helper()
	rp := sha256.Sum256([]byte(a.RPID))
	ad := append([]byte{}, rp[:]...)
	ad = append(ad, a.flags(false))
	ad = binary.BigEndian.AppendUint32(ad, a.Counter)
	cd := a.clientData("webauthn.get", challenge)
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.Key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"id": b64.EncodeToString(a.CredID), "rawId": b64.EncodeToString(a.CredID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON": b64.EncodeToString(cd), "authenticatorData": b64.EncodeToString(ad),
			"signature": b64.EncodeToString(sig), "userHandle": b64.EncodeToString(a.UserHandle),
		},
	})
	return body
}
