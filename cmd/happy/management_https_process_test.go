package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/passkey"
	"io"
	"math/big"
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

func nativeManagementTLSFixture(t *testing.T, dir string, includeIP ...bool) (string, string, *x509.CertPool) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Owned synthetic CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"localhost"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if len(includeIP) > 0 && includeIP[0] {
		leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}

	der, e := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	private, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	cert := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), caPEM...)
	raw, _ := json.Marshal(map[string]string{"certificatePEM": string(cert), "privateKeyPEM": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))})
	input := filepath.Join(dir, "management-tls.json")
	caPath := filepath.Join(dir, "public-ca.pem")
	if e = os.WriteFile(input, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(caPath, caPEM, 0600); e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	return input, caPath, roots
}
func TestManagementHTTPSActualNativeFormalPasskey(t *testing.T) {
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
	origin := "https://localhost:" + port
	tlsInput, caPath, roots := nativeManagementTLSFixture(t, dir)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRcloneCLIHelperProcess$", "--", "--data="+dir, "--listen="+bind, "--passkey-origin="+origin, "--passkey-rp-id=localhost", "--management-origin="+origin, "--management-tls-input="+tlsInput)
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
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "localhost"}, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", bind)
	}}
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
	health := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRcloneCLIHelperProcess$", "--", "--healthcheck", "--listen="+bind, "--management-origin="+origin, "--management-ca="+caPath)
	health.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	if out, e := health.CombinedOutput(); e != nil {
		t.Fatal("exact configured healthcheck failed", e, string(out))
	}
	stamp, grantOwnerStamp := "", ""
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
		if path == "/api/mcp/grants" {
			r.Header.Set("X-Happy-Owner", grantOwnerStamp)
		}
		resp, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		for _, c := range resp.Cookies() {
			if !c.Secure {
				t.Fatal("non-secure HTTPS cookie", c.Name)
			}
		}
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
	var management struct{ OwnerStamp string }
	if e = json.Unmarshal(call("/api/state", nil), &management); e != nil || management.OwnerStamp == "" {
		t.Fatal("could not read the ordinary owner context", e)
	}
	grantOwnerStamp = management.OwnerStamp
	var grants struct {
		Available *bool
		Reason    string
		Items     []core.MCPGrantView
	}
	if e = json.Unmarshal(call("/api/mcp/grants", nil), &grants); e != nil ||
		grants.Available == nil || *grants.Available || grants.Reason != "mcp_native_local_required" ||
		grants.Items == nil || len(grants.Items) != 0 {
		t.Fatal("enrolled HTTPS owner must see unsupported native local grants, not transport or account refusal", e)
	}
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
	r, _ := http.NewRequest("POST", origin+"/api/login", strings.NewReader(`{}`))
	r.Header.Set("Origin", "http://localhost:"+port)
	res, e := client.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatal("wrong origin accepted", res.StatusCode)
	}
	plain := &http.Client{Timeout: time.Second}
	res, e = plain.Get("http://" + bind + "/api/auth/mode")
	if e == nil {
		res.Body.Close()
		if res.StatusCode == 200 {
			t.Fatal("plaintext accepted")
		}
	}
}
