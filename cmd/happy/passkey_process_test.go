package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"github.com/fxamacker/cbor/v2"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/passkey"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func nativePKB64(v []byte) string { return base64.RawURLEncoding.EncodeToString(v) }
func nativePKClient(challenge, origin, kind string) []byte {
	b, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}
func nativePKRegistration(t *testing.T, c, origin string, flags byte) ([]byte, *ecdsa.PrivateKey, []byte) {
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
	rp := sha256.Sum256([]byte("localhost"))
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
	raw, _ := json.Marshal(map[string]any{"id": nativePKB64(id), "rawId": nativePKB64(id), "type": "public-key", "response": map[string]any{"clientDataJSON": nativePKB64(nativePKClient(c, origin, "webauthn.create")), "attestationObject": nativePKB64(obj), "transports": []string{"internal"}}, "clientExtensionResults": map[string]any{}})
	return raw, key, id
}
func nativePKAssertion(t *testing.T, key *ecdsa.PrivateKey, id []byte, c, origin string, count uint32, flags byte) []byte {
	t.Helper()
	rp := sha256.Sum256([]byte("localhost"))
	ad := append([]byte{}, rp[:]...)
	ad = append(ad, flags)
	ad = binary.BigEndian.AppendUint32(ad, count)
	cd := nativePKClient(c, origin, "webauthn.get")
	h := sha256.Sum256(cd)
	signed := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, e := ecdsa.SignASN1(rand.Reader, key, signed[:])
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(map[string]any{"id": nativePKB64(id), "rawId": nativePKB64(id), "type": "public-key", "response": map[string]any{"clientDataJSON": nativePKB64(cd), "authenticatorData": nativePKB64(ad), "signature": nativePKB64(sig)}, "clientExtensionResults": map[string]any{}})
	return raw
}

func TestPasskeyActualNativeStartupFormalEnrollmentLogin(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private-state")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	policy, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned passkey fixture","license":"CC0 test fixture","entries":["blocked synthetic password"]}`))
	if e != nil {
		t.Fatal(e)
	}
	local, e := core.OpenLocalIdentity(filepath.Join(dir, "state.json"), policy)
	if e != nil {
		t.Fatal(e)
	}
	password := "synthetic native passkey startup fixture"
	plan, e := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "startup-owner", DisplayName: "Owned passkey fixture"}, password)
	if e != nil {
		local.Close()
		t.Fatal(e)
	}
	if _, e = local.Execute(plan.ID, true); e != nil {
		local.Close()
		t.Fatal(e)
	}
	local.Close()
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	bind := listener.Addr().String()
	_, port, _ := net.SplitHostPort(bind)
	listener.Close()
	origin := "http://localhost:" + port
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRcloneCLIHelperProcess$", "--", "--data="+dir, "--listen="+bind, "--passkey-origin="+origin, "--passkey-rp-id=localhost")
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	log, e := os.Create(filepath.Join(t.TempDir(), "startup.log"))
	if e != nil {
		t.Fatal(e)
	}
	defer log.Close()
	cmd.Stdout = log
	cmd.Stderr = log
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			cancel()
			<-done
		}
	}()
	jar, _ := cookiejar.New(nil)
	transport := &http.Transport{Proxy: nil}
	defer transport.CloseIdleConnections()
	client := &http.Client{Jar: jar, Transport: transport, Timeout: 2 * time.Second}
	until := time.Now().Add(10 * time.Second)
	ready := false
	for time.Now().Before(until) {
		resp, e := client.Get(origin + "/api/passkey/mode")
		if e == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode == 200 {
				ready = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		raw, _ := os.ReadFile(log.Name())
		t.Fatal("native passkey startup unavailable", string(raw))
	}
	health := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRcloneCLIHelperProcess$", "--", "--healthcheck", "--listen="+bind, "--passkey-origin="+origin, "--passkey-rp-id=localhost")
	health.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	if out, e := health.CombinedOutput(); e != nil {
		t.Fatal("exact configured healthcheck failed", e, string(out))
	}
	stamp := ""
	call := func(path string, v any) []byte {
		t.Helper()
		method := "GET"
		var body io.Reader
		if v != nil {
			method = "POST"
			raw, _ := json.Marshal(v)
			body = bytes.NewReader(raw)
		}
		r, e := http.NewRequest(method, origin+path, body)
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Origin", origin)
		if v != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		if stamp != "" {
			r.Header.Set("X-Happy-Session", stamp)
		}
		resp, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		raw, e := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if e != nil || resp.StatusCode != 200 {
			t.Fatal(path, resp.StatusCode, e, string(raw))
		}
		return raw
	}
	call("/api/login", map[string]string{"username": "startup-owner", "password": password})
	var me struct {
		Session  struct{ Stamp string }
		Identity struct{ Username string }
	}
	if e = json.Unmarshal(call("/api/account/me", nil), &me); e != nil || me.Identity.Username != "startup-owner" {
		t.Fatal(e)
	}
	stamp = me.Session.Stamp
	var creation passkey.Registration
	if e = json.Unmarshal(call("/api/passkey/enroll-begin", map[string]string{"currentPassword": password, "label": "Native fixture key"}), &creation); e != nil {
		t.Fatal(e)
	}
	proof, key, id := nativePKRegistration(t, creation.Options.Response.Challenge.String(), origin, 5)
	var review core.PasskeyPlan
	if e = json.Unmarshal(call("/api/passkey/enroll-preview", map[string]any{"attemptId": creation.ID, "response": json.RawMessage(proof)}), &review); e != nil {
		t.Fatal(e)
	}
	var job core.Job
	if e = json.Unmarshal(call("/api/passkey/execute", map[string]any{"planId": review.ID, "key": "native-enroll-fixture", "confirm": true}), &job); e != nil || job.Status != "succeeded" {
		t.Fatal(e)
	}
	call("/api/passkey/receipt", map[string]string{"jobId": job.ID})
	call("/api/logout", map[string]any{})
	stamp = ""
	call("/api/passkey/mode", nil)
	var a passkey.Assertion
	if e = json.Unmarshal(call("/api/passkey/login-begin", map[string]string{"username": "startup-owner"}), &a); e != nil {
		t.Fatal(e)
	}
	signed := nativePKAssertion(t, key, id, a.Options.Response.Challenge.String(), origin, 1, 5)
	call("/api/passkey/login-finish", map[string]any{"attemptId": a.ID, "response": json.RawMessage(signed)})
	if e = json.Unmarshal(call("/api/account/me", nil), &me); e != nil || me.Identity.Username != "startup-owner" || me.Session.Stamp == stamp {
		t.Fatal("native formal session unavailable", e)
	}
	for _, path := range []string{"/api/auth/mode", "/health/ready"} {
		r, _ := http.NewRequest("GET", origin+path, nil)
		r.Host = bind
		resp, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Fatal("literal Host alias reached fixed-authority server", path, resp.StatusCode)
		}
	}
}
func TestPasskeyCLIRejectsExplicitEmptyFlagsInSpecialModes(t *testing.T) {
	for _, name := range []string{"passkey-origin", "passkey-rp-id"} {
		for _, mode := range []struct{ arg, want string }{{"--healthcheck", "healthcheck_conflict"}, {"--recovery-inspect=owned", "recovery_inspection_conflict"}, {"--identity-action=initialize", "passkey_startup_lifecycle_conflict"}} {
			t.Run(name+mode.arg, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRcloneCLIHelperProcess$", "--", mode.arg, "--"+name+"=")
				cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
				raw, e := cmd.CombinedOutput()
				if e == nil || !strings.Contains(string(raw), mode.want) {
					t.Fatal(e, string(raw))
				}
			})
		}
	}
}
