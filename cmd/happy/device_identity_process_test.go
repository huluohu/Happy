package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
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
	"sync"
	"testing"
	"time"
)

type nativeDeviceClient struct {
	client               *http.Client
	origin, stamp, owner string
}
type nativeDeviceReply struct {
	status  int
	body    []byte
	cookies []*http.Cookie
}

func nativeDeviceHTTPClient(t *testing.T, bind, origin string, roots *x509.CertPool) *nativeDeviceClient {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "localhost"}, DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
		if address != strings.TrimPrefix(origin, "https://") {
			return nil, fmt.Errorf("fixture refuses non-owned authority")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp4", bind)
	}}
	t.Cleanup(transport.CloseIdleConnections)
	return &nativeDeviceClient{client: &http.Client{Jar: jar, Transport: transport, Timeout: 3 * time.Second}, origin: origin}
}
func (c *nativeDeviceClient) call(t *testing.T, path string, value any) nativeDeviceReply {
	t.Helper()
	method := "GET"
	var body io.Reader
	if value != nil {
		method = "POST"
		raw, e := json.Marshal(value)
		if e != nil {
			t.Fatal(e)
		}
		body = bytes.NewReader(raw)
	}
	r, e := http.NewRequest(method, c.origin+path, body)
	if e != nil {
		t.Fatal(e)
	}
	r.Header.Set("Origin", c.origin)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if value != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if c.stamp != "" {
		r.Header.Set("X-Happy-Session", c.stamp)
	}
	if c.owner != "" {
		r.Header.Set("X-Happy-Owner", c.owner)
	}
	response, e := c.client.Do(r)
	if e != nil {
		t.Fatal(path, e)
	}
	defer response.Body.Close()
	if response.TLS == nil || response.TLS.Version < tls.VersionTLS12 {
		t.Fatal("native fixture lost actual TLS")
	}
	for _, cookie := range response.Cookies() {
		if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
			t.Fatal("native cookie security changed", cookie.Name)
		}
	}
	raw, e := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	if e != nil {
		t.Fatal(e)
	}
	return nativeDeviceReply{response.StatusCode, raw, response.Cookies()}
}
func (c *nativeDeviceClient) require(t *testing.T, path string, value any) []byte {
	t.Helper()
	r := c.call(t, path, value)
	if r.status != 200 {
		t.Fatal(path, r.status, string(r.body))
	}
	return r.body
}
func (c *nativeDeviceClient) refresh(t *testing.T) {
	t.Helper()
	c.stamp = ""
	c.owner = ""
	var state struct {
		SessionStamp string `json:"sessionStamp"`
		OwnerStamp   string `json:"ownerStamp"`
	}
	if json.Unmarshal(c.require(t, "/api/state", nil), &state) != nil || state.SessionStamp == "" || state.OwnerStamp == "" {
		t.Fatal("native tracked owner unavailable")
	}
	c.stamp = state.SessionStamp
	c.owner = state.OwnerStamp
}
func (c *nativeDeviceClient) passwordLogin(t *testing.T, password string) {
	t.Helper()
	c.stamp = ""
	c.owner = ""
	c.require(t, "/api/passkey/mode", nil)
	c.require(t, "/api/login", map[string]string{"username": "startup-owner", "password": password})
	c.refresh(t)
}
func (c *nativeDeviceClient) deviceLogin(t *testing.T, key *ecdsa.PrivateKey, id []byte, count uint32) {
	t.Helper()
	c.stamp = ""
	c.owner = ""
	c.require(t, "/api/passkey/mode", nil)
	var a passkey.Assertion
	if e := json.Unmarshal(c.require(t, "/api/passkey/login-begin", map[string]string{"username": "startup-owner"}), &a); e != nil {
		t.Fatal(e)
	}
	proof := nativePKAssertion(t, key, id, a.Options.Response.Challenge.String(), c.origin, count, 5)
	c.require(t, "/api/passkey/login-finish", map[string]any{"attemptId": a.ID, "response": json.RawMessage(proof)})
	c.refresh(t)
}
func startNativeDeviceProcess(t *testing.T, dir, bind, origin, tlsInput, activation string, roots *x509.CertPool) func() {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	args := []string{"-test.run=^TestRcloneCLIHelperProcess$", "--", "--data=" + dir, "--listen=" + bind, "--management-origin=" + origin, "--management-tls-input=" + tlsInput, "--passkey-origin=" + origin, "--passkey-rp-id=localhost"}
	if activation != "" {
		args = append(args, "--device-authorization="+activation)
	}
	cmd := exec.CommandContext(ctx, os.Args[0], args...)
	if binary := os.Getenv("HAPPY_NATIVE_DEVICE_WITNESS_BINARY"); binary != "" {
		cmd = exec.CommandContext(ctx, binary, args[2:]...)
	}
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	log, e := os.Create(filepath.Join(t.TempDir(), "native.log"))
	if e != nil {
		cancel()
		t.Fatal(e)
	}
	cmd.Stdout = log
	cmd.Stderr = log
	if e = cmd.Start(); e != nil {
		cancel()
		log.Close()
		t.Fatal(e)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = cmd.Process.Signal(os.Interrupt)
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				cancel()
				<-done
			}
			cancel()
			log.Close()
		})
	}
	t.Cleanup(stop)
	client := nativeDeviceHTTPClient(t, bind, origin, roots)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			raw, _ := os.ReadFile(log.Name())
			t.Fatal("production run ended before ready", string(raw))
		default:
		}
		response, e := client.client.Get(origin + "/api/auth/mode")
		if e == nil {
			io.Copy(io.Discard, response.Body)
			response.Body.Close()
			if response.StatusCode == 200 {
				return stop
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("native production readiness deadline")
	return stop
}
func TestDeviceAuthorizationActualNativeHTTPSActivationRestartOffAndRevoke(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private-state")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	policy, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned M18 fixture","license":"CC0 test fixture","entries":["blocked synthetic password"]}`))
	if e != nil {
		t.Fatal(e)
	}
	local, e := core.OpenLocalIdentity(filepath.Join(dir, "state.json"), policy)
	if e != nil {
		t.Fatal(e)
	}
	password := "synthetic native device authorization fixture"
	initial, e := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "startup-owner", DisplayName: "Owned M18 primary"}, password)
	if e != nil {
		local.Close()
		t.Fatal(e)
	}
	if _, e = local.Execute(initial.ID, true); e != nil {
		local.Close()
		t.Fatal(e)
	}
	local.Close()
	// No hand-seeded account/verifier/principal. This is the real native local
	// initialization mechanism, with explicit test confirmation; controlling TTY
	// UI/prompt qualification is separate and is not claimed by this fixture.
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	bind := listener.Addr().String()
	_, port, _ := net.SplitHostPort(bind)
	listener.Close()
	origin := "https://localhost:" + port
	tlsInput, _, roots := nativeManagementTLSFixture(t, dir)
	stop := startNativeDeviceProcess(t, dir, bind, origin, tlsInput, "true", roots)
	owner := nativeDeviceHTTPClient(t, bind, origin, roots)
	device := nativeDeviceHTTPClient(t, bind, origin, roots)
	owner.passwordLogin(t, password)
	var mode struct {
		Available bool `json:"available"`
	}
	if e = json.Unmarshal(device.require(t, "/api/device-identity/mode", nil), &mode); e != nil || !mode.Available {
		t.Fatal("explicit native activation unavailable", e)
	}
	var begin core.DeviceRegistration
	if e = json.Unmarshal(device.require(t, "/api/device-identity/request/begin", map[string]string{"username": "startup-owner", "label": "Owned native second client"}), &begin); e != nil {
		t.Fatal(e)
	}
	raw, key, id := nativePKRegistration(t, begin.Registration.Options.Response.Challenge.String(), origin, 5)
	var proof core.DeviceProofChallenge
	if e = json.Unmarshal(device.require(t, "/api/device-identity/request/register", map[string]any{"requestId": begin.RequestID, "response": json.RawMessage(raw)}), &proof); e != nil {
		t.Fatal(e)
	}
	signed := nativePKAssertion(t, key, id, proof.Assertion.Options.Response.Challenge.String(), origin, 1, 5)
	var ready core.DeviceRequestStatus
	if e = json.Unmarshal(device.require(t, "/api/device-identity/request/prove", map[string]any{"requestId": begin.RequestID, "response": json.RawMessage(signed)}), &ready); e != nil || ready.State != "ready" {
		t.Fatal(e)
	}
	if r := device.call(t, "/api/state", nil); r.status != 401 {
		t.Fatal("unapproved native candidate obtained API", r.status)
	}
	var review core.DeviceAuthorizationReview
	if e = json.Unmarshal(owner.require(t, "/api/device-identity/approve/preview", map[string]string{"code": ready.Code, "expiresAt": time.Now().UTC().Add(time.Hour).Truncate(time.Second).Format("2006-01-02T15:04:05.000Z")}), &review); e != nil || review.Account != "startup-owner" || review.KeyDigest != ready.KeyDigest {
		t.Fatal("native approval binding", e)
	}
	owner.require(t, "/api/device-identity/execute", map[string]any{"planId": review.ID, "key": "k-" + strings.Repeat("a", 32), "confirm": true})
	poll := device.call(t, "/api/device-identity/request/status", map[string]string{"requestId": begin.RequestID})
	if poll.status != 200 || len(poll.cookies) != 0 || json.Unmarshal(poll.body, &ready) != nil || ready.State != "approved" {
		t.Fatal("native poll granted session or lost exact result", poll.status)
	}
	device.deviceLogin(t, key, id, 2)
	stop()
	// Reopen active grant WITHOUT activation flag: neither old registry cookies
	// nor ordinary M17 may bypass absent M18. Fresh primary account still works.
	stop = startNativeDeviceProcess(t, dir, bind, origin, tlsInput, "", roots)
	if r := device.call(t, "/api/state", nil); r.status != 401 {
		t.Fatal("old device session survived production restart", r.status)
	}
	owner.passwordLogin(t, password)
	if e = json.Unmarshal(owner.require(t, "/api/device-identity/mode", nil), &mode); e != nil || mode.Available {
		t.Fatal("omitted flag enabled durable tagged key", e)
	}
	var list core.DeviceAuthorizationsPage
	if e = json.Unmarshal(owner.require(t, "/api/device-identity/devices", map[string]uint64{"offset": 0, "version": 0}), &list); e != nil || list.Available || len(list.Devices) != 1 || list.Devices[0].Active {
		t.Fatal("disabled native list activated grant", e)
	}
	device.stamp = ""
	device.owner = ""
	device.require(t, "/api/passkey/mode", nil)
	if r := device.call(t, "/api/passkey/login-begin", map[string]string{"username": "startup-owner"}); r.status != 401 {
		t.Fatal("M17 bypassed disabled M18", r.status)
	}
	stop()
	stop = startNativeDeviceProcess(t, dir, bind, origin, tlsInput, "true", roots)
	owner.passwordLogin(t, password)
	device.require(t, "/api/device-identity/mode", nil)
	if r := device.call(t, "/api/device-identity/request/status", map[string]string{"requestId": begin.RequestID}); r.status != 401 {
		t.Fatal("restart revived old RAM request", r.status)
	}
	device.deviceLogin(t, key, id, 3)
	var revoke core.DeviceAuthorizationReview
	if e = json.Unmarshal(owner.require(t, "/api/device-identity/revoke/preview", map[string]string{"deviceId": review.DeviceID}), &revoke); e != nil {
		t.Fatal(e)
	}
	owner.require(t, "/api/device-identity/execute", map[string]any{"planId": revoke.ID, "key": "k-" + strings.Repeat("b", 32), "confirm": true})
	if r := device.call(t, "/api/state", nil); r.status != 401 {
		t.Fatal("native revoked device kept API", r.status)
	}
	owner.require(t, "/api/state", nil)
	owner.require(t, "/api/device-identity/receipt", map[string]string{"planId": revoke.ID})
	stop()
	if _, e = os.Stat(filepath.Join(dir, "access-token")); !os.IsNotExist(e) {
		t.Fatal("formal primary flow created bootstrap credential", e)
	}
}
