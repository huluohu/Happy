package passkey

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/webauthn"
)

func fixture(t *testing.T) (*Manager, User) {
	t.Helper()
	m, e := New(Config{Origin: "https://happy.example.test", RPID: "happy.example.test"})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { m.Close() })
	return m, User{ID: []byte(strings.Repeat("x", 32)), Name: "fixture-owner", DisplayName: "Fixture Owner"}
}
func b64(v []byte) string { return base64.RawURLEncoding.EncodeToString(v) }
func client(challenge, origin, kind string) []byte {
	b, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}
func registration(t *testing.T, c, origin string, flags byte) ([]byte, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	id := make([]byte, 32)
	rand.Read(id)
	pk, e := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: key.X.FillBytes(make([]byte, 32)), -3: key.Y.FillBytes(make([]byte, 32))})
	if e != nil {
		t.Fatal(e)
	}
	rp := sha256.Sum256([]byte("happy.example.test"))
	ad := append([]byte{}, rp[:]...)
	ad = append(ad, flags|0x40, 0, 0, 0, 0)
	ad = append(ad, make([]byte, 16)...)
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(id)))
	ad = append(ad, id...)
	ad = append(ad, pk...)
	obj, e := cbor.Marshal(map[string]any{"fmt": "none", "authData": ad, "attStmt": map[string]any{}})
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(map[string]any{"id": b64(id), "rawId": b64(id), "type": "public-key", "response": map[string]any{"clientDataJSON": b64(client(c, origin, "webauthn.create")), "attestationObject": b64(obj), "transports": []string{"internal"}}, "clientExtensionResults": map[string]any{}})
	return raw, key, id
}
func assertion(t *testing.T, key *ecdsa.PrivateKey, id []byte, c, origin string, count uint32, flags byte) []byte {
	t.Helper()
	rp := sha256.Sum256([]byte("happy.example.test"))
	ad := append([]byte{}, rp[:]...)
	ad = append(ad, flags)
	ad = binary.BigEndian.AppendUint32(ad, count)
	cd := client(c, origin, "webauthn.get")
	h := sha256.Sum256(cd)
	signed := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, e := ecdsa.SignASN1(rand.Reader, key, signed[:])
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(map[string]any{"id": b64(id), "rawId": b64(id), "type": "public-key", "response": map[string]any{"clientDataJSON": b64(cd), "authenticatorData": b64(ad), "signature": b64(sig)}, "clientExtensionResults": map[string]any{}})
	return raw
}
func TestConfigExactOriginAndRP(t *testing.T) {
	for _, c := range []Config{{}, {Origin: "http://happy.example.test", RPID: "happy.example.test"}, {Origin: "https://happy.example.test/", RPID: "happy.example.test"}, {Origin: "https://happy.example.test", RPID: "example.test"}, {Origin: "https://happy.example.test:443", RPID: "happy.example.test"}, {Origin: "https://127.0.0.1", RPID: "127.0.0.1"}, {Origin: "https://com", RPID: "com"}} {
		if m, e := New(c); e == nil {
			m.Close()
			t.Fatalf("unsafe config accepted %+v", c)
		}
	}
	m, e := New(Config{Origin: "http://localhost:8080", RPID: "localhost"})
	if e != nil {
		t.Fatal(e)
	}
	m.Close()
}
func TestRealRegistrationAssertionAndReplay(t *testing.T) {
	m, u := fixture(t)
	ctx := context.Background()
	r, e := m.BeginRegistration(ctx, u, "exact-browser-account-session")
	if e != nil {
		t.Fatal(e)
	}
	raw, key, id := registration(t, r.Options.Response.Challenge.String(), "https://happy.example.test", 5)
	cred, e := m.FinishRegistration(ctx, r.ID, "exact-browser-account-session", raw)
	if e != nil {
		t.Fatal(e)
	}
	if string(cred.ID) != string(id) || !cred.Flags.UserVerified {
		t.Fatal("unverified credential")
	}
	if _, e = m.FinishRegistration(ctx, r.ID, "exact-browser-account-session", raw); !errors.Is(e, ErrAttempt) {
		t.Fatal("registration replay", e)
	}
	u.Credentials = []webauthn.Credential{*cred}
	a, e := m.BeginLogin(ctx, u, "login-browser")
	if e != nil {
		t.Fatal(e)
	}
	proof := assertion(t, key, id, a.Options.Response.Challenge.String(), "https://happy.example.test", 1, 5)
	next, e := m.FinishLogin(ctx, a.ID, "login-browser", proof)
	if e != nil || next.Authenticator.SignCount != 1 {
		t.Fatal(next, e)
	}
	if _, e = m.FinishLogin(ctx, a.ID, "login-browser", proof); !errors.Is(e, ErrAttempt) {
		t.Fatal("assertion replay", e)
	}
}
func TestRegistrationRejectsWrongOriginMissingUVAndMalformedConsumes(t *testing.T) {
	for _, kind := range []string{"origin", "uv", "challenge", "malformed", "binding", "crossorigin", "duplicate"} {
		t.Run(kind, func(t *testing.T) {
			m, u := fixture(t)
			r, e := m.BeginRegistration(context.Background(), u, "bound")
			if e != nil {
				t.Fatal(e)
			}
			origin, challenge, flags := "https://happy.example.test", r.Options.Response.Challenge.String(), byte(5)
			if kind == "origin" {
				origin = "https://evil.example.test"
			}
			if kind == "uv" {
				flags = 1
			}
			if kind == "challenge" {
				challenge = b64(make([]byte, 32))
			}
			raw, _, _ := registration(t, challenge, origin, flags)
			binding := "bound"
			if kind == "malformed" {
				raw = []byte(`{`)
			}
			if kind == "binding" {
				binding = "other"
			}
			if kind == "crossorigin" {
				var v map[string]any
				json.Unmarshal(raw, &v)
				response := v["response"].(map[string]any)
				cd := client(challenge, origin, "webauthn.create")
				cd = []byte(strings.Replace(string(cd), `"crossOrigin":false`, `"crossOrigin":true`, 1))
				response["clientDataJSON"] = b64(cd)
				raw, _ = json.Marshal(v)
			}
			if kind == "duplicate" {
				raw = append([]byte(`{"type":"public-key",`), raw[1:]...)
			}
			if _, e = m.FinishRegistration(context.Background(), r.ID, binding, raw); e == nil {
				t.Fatal("invalid proof accepted")
			}
			if _, e = m.FinishRegistration(context.Background(), r.ID, "bound", raw); !errors.Is(e, ErrAttempt) {
				t.Fatal("failed attempt reusable", e)
			}
		})
	}
}
func TestRealCounterBackupAndSignaturePolicy(t *testing.T) {
	m, u := fixture(t)
	ctx := context.Background()
	r, _ := m.BeginRegistration(ctx, u, "enroll")
	raw, key, id := registration(t, r.Options.Response.Challenge.String(), "https://happy.example.test", 13)
	cred, e := m.FinishRegistration(ctx, r.ID, "enroll", raw)
	if e != nil {
		t.Fatal(e)
	}
	u.Credentials = []webauthn.Credential{*cred}
	for _, tc := range []struct {
		name  string
		count uint32
		flags byte
		bad   bool
	}{{"synced-zero", 0, 29, false}, {"advance", 2, 13, false}, {"regression", 1, 13, true}, {"same", 2, 13, true}, {"backup-inconsistent", 3, 5, true}, {"bs-without-be", 3, 21, true}, {"bad-signature", 3, 13, true}, {"uv", 3, 9, true}} {
		t.Run(tc.name, func(t *testing.T) {
			a, e := m.BeginLogin(ctx, u, "login")
			if e != nil {
				t.Fatal(e)
			}
			useKey := key
			if tc.name == "bad-signature" {
				useKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			}
			v, e := m.FinishLogin(ctx, a.ID, "login", assertion(t, useKey, id, a.Options.Response.Challenge.String(), "https://happy.example.test", tc.count, tc.flags))
			if tc.bad {
				if e == nil {
					t.Fatal("unsafe assertion accepted")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			u.Credentials = []webauthn.Credential{*v}
			if v.Flags.BackupState != (tc.flags&16 != 0) {
				t.Fatal("backup state not preserved")
			}
		})
	}
}
func TestAttemptExpiryCapacityCancelAndClose(t *testing.T) {
	m, u := fixture(t)
	now := time.Now()
	m.now = func() time.Time { return now }
	ctx := context.Background()
	first, _ := m.BeginRegistration(ctx, u, "bound")
	for i := 1; i < 64; i++ {
		if _, e := m.BeginRegistration(ctx, u, "bound"); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := m.BeginRegistration(ctx, u, "bound"); !errors.Is(e, ErrCapacity) {
		t.Fatal(e)
	}
	now = now.Add(3 * time.Minute)
	raw, _, _ := registration(t, first.Options.Response.Challenge.String(), "https://happy.example.test", 5)
	if _, e := m.FinishRegistration(ctx, first.ID, "bound", raw); !errors.Is(e, ErrAttempt) {
		t.Fatal(e)
	}
	c, cancel := context.WithCancel(ctx)
	cancel()
	if _, e := m.BeginRegistration(c, u, "bound"); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	m.Close()
	if _, e := m.BeginRegistration(ctx, u, "bound"); !errors.Is(e, ErrClosed) {
		t.Fatal(e)
	}
}

func TestOptionsCannotMutateOwnedCredentialSnapshot(t *testing.T) {
	m, u := fixture(t)
	ctx := context.Background()
	r, _ := m.BeginRegistration(ctx, u, "enroll")
	raw, key, id := registration(t, r.Options.Response.Challenge.String(), "https://happy.example.test", 5)
	cred, e := m.FinishRegistration(ctx, r.ID, "enroll", raw)
	if e != nil {
		t.Fatal(e)
	}
	u.Credentials = []webauthn.Credential{*cred}
	a, e := m.BeginLogin(ctx, u, "bound")
	if e != nil {
		t.Fatal(e)
	}
	// Returned options are caller-owned DTOs, not write access into the verifier.
	a.Options.Response.AllowedCredentials[0].CredentialID[0] ^= 255
	if _, e = m.FinishLogin(ctx, a.ID, "bound", assertion(t, key, id, a.Options.Response.Challenge.String(), "https://happy.example.test", 1, 5)); e != nil {
		t.Fatal("returned options altered retained credential snapshot", e)
	}
}
