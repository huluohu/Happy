package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptrace"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

type reloadTestCA struct {
	cert *x509.Certificate
	der  []byte
	key  *ecdsa.PrivateKey
}

func reloadCA(t *testing.T, serial int64) reloadTestCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Owned reload test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(12 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return reloadTestCA{cert, der, key}
}

func (ca reloadTestCA) material(t *testing.T, serial int64, expires time.Time) ([]byte, [32]byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return ca.materialWithKey(t, serial, expires, key)
}

func (ca reloadTestCA) materialWithKey(t *testing.T, serial int64, expires time.Time, key *ecdsa.PrivateKey) ([]byte, [32]byte) {
	t.Helper()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: expires, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	full := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.der})...)
	raw, err := json.Marshal(map[string]string{"certificatePEM": string(full), "privateKeyPEM": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}))})
	if err != nil {
		t.Fatal(err)
	}
	return raw, sha256.Sum256(der)
}

func TestNativeManagementTLSReloadKeepsEndpointAndPinsIssuer(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	const username = "tls-reload-owner"
	const password = "owned synthetic tls reload fixture password"
	policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned reload fixture","license":"CC0 test fixture","entries":["blocked synthetic password"]}`))
	if err != nil {
		t.Fatal(err)
	}
	local, err := core.OpenLocalIdentity(filepath.Join(dir, "state.json"), policy)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: username, DisplayName: "Owned TLS reload test"}, password)
	if err == nil {
		_, err = local.Execute(plan.ID, true)
	}
	local.Close()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "management-tls.json")
	logPath := filepath.Join(t.TempDir(), "startup.log")
	log, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	ca, other := reloadCA(t, 1), reloadCA(t, 2)
	now := time.Now()
	initial, first := ca.material(t, 3, now.Add(time.Hour))
	foreign, _ := other.material(t, 4, now.Add(3*time.Hour))
	updated, second := ca.material(t, 5, now.Add(2*time.Hour))
	replace := func(raw []byte) {
		t.Helper()
		tmp := path + ".new"
		if err := os.WriteFile(tmp, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, path); err != nil {
			t.Fatal(err)
		}
	}
	replace(initial)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bind := l.Addr().String()
	_, port, _ := net.SplitHostPort(bind)
	l.Close()
	origin := "https://localhost:" + port
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
	defer cancel()
	args := []string{"--data=" + dir, "--listen=" + bind, "--management-origin=" + origin, "--management-tls-input=" + path, "--management-tls-reload"}
	cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	if binary := os.Getenv("HAPPY_TLS_RELOAD_WITNESS_BINARY"); binary != "" {
		cmd = exec.CommandContext(ctx, binary, args...)
	}
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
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
	roots := x509.NewCertPool()
	// Trust both CAs at the client to ensure a rejected staged issuer is a server rule.
	roots.AddCert(ca.cert)
	roots.AddCert(other.cert)
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost"}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", bind)
	}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 2 * time.Second}
	fingerprint := func() ([32]byte, error) {
		res, err := client.Get(origin + "/health/ready")
		if err != nil {
			return [32]byte{}, err
		}
		defer res.Body.Close()
		_, _ = io.Copy(io.Discard, res.Body)
		if res.StatusCode != 200 || res.TLS == nil || len(res.TLS.PeerCertificates) == 0 {
			t.Fatalf("management HTTPS readiness unavailable: %d", res.StatusCode)
		}
		return sha256.Sum256(res.TLS.PeerCertificates[0].Raw), nil
	}
	logContains := func(substr string) bool { b, _ := os.ReadFile(logPath); return bytes.Contains(b, []byte(substr)) }
	eventually := func(label string, wait time.Duration, f func() bool) {
		t.Helper()
		for deadline := time.Now().Add(wait); time.Now().Before(deadline); {
			if f() {
				return
			}
			time.Sleep(75 * time.Millisecond)
		}
		b, _ := os.ReadFile(logPath)
		if bytes.Contains(b, []byte("flag provided but not defined")) {
			t.Fatalf("%s: management TLS reload flag not implemented", label)
		}
		t.Fatalf("%s: not observed", label)
	}
	eventually("original HTTPS entrypoint", 4*time.Second, func() bool { got, e := fingerprint(); return e == nil && got == first })
	keep := tr.Clone()
	keep.DisableKeepAlives = false
	defer keep.CloseIdleConnections()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	session := &http.Client{Transport: keep, Jar: jar, Timeout: 2 * time.Second}
	mode, err := session.Get(origin + "/api/auth/mode")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, mode.Body)
	mode.Body.Close()
	if mode.StatusCode != http.StatusOK {
		t.Fatal("login intent unavailable", mode.StatusCode)
	}
	loginBytes, _ := json.Marshal(map[string]string{"username": username, "password": password})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, origin+"/api/login", bytes.NewReader(loginBytes))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/json")
	login, err := session.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, login.Body)
	login.Body.Close()
	if login.StatusCode != http.StatusOK {
		t.Fatal("initial session not authenticated", login.StatusCode)
	}
	var expectedStamp string
	observe := func() (net.Conn, [32]byte) {
		t.Helper()
		var conn net.Conn
		tc := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
			conn = info.Conn
		}})
		req, err := http.NewRequestWithContext(tc, http.MethodGet, origin+"/api/account/me", nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := session.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != 200 || conn == nil || res.TLS == nil || len(res.TLS.PeerCertificates) == 0 {
			t.Fatal("existing HTTPS connection unavailable")
		}
		var me struct {
			Identity struct{ Username string }
			Session  struct{ Stamp string }
		}
		if err := json.NewDecoder(res.Body).Decode(&me); err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, res.Body); err != nil {
			t.Fatal(err)
		}
		if me.Identity.Username != username || me.Session.Stamp == "" ||
			(expectedStamp != "" && expectedStamp != me.Session.Stamp) {
			t.Fatal("original owner session not preserved")
		}
		expectedStamp = me.Session.Stamp
		return conn, sha256.Sum256(res.TLS.PeerCertificates[0].Raw)
	}
	openConn, openFingerprint := observe()
	if openFingerprint != first {
		t.Fatal("old live connection not established")
	}
	replace(foreign)
	eventually("same subject but unexpected issuer key rejected", 13*time.Second, func() bool { return logContains("management_tls_reload_rejected") })
	if got, e := fingerprint(); e != nil || got != first {
		t.Fatalf("initial certificate lost: %x %v", got, e)
	}
	caPath := filepath.Join(dir, "confirm-ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.der}), 0600); err != nil {
		t.Fatal(err)
	}

	confirm := func(expect [32]byte, want string, success bool, publicCA ...bool) {
		t.Helper()
		source := "--input=" + path
		if len(publicCA) > 0 && publicCA[0] {
			source = "--trust-ca=" + caPath
		}
		arguments := []string{"tls-confirm", "--origin=" + origin, source, "--expect-leaf-sha256=" + hex.EncodeToString(expect[:])}
		proc := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, arguments...)...)
		proc.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
		if binary := os.Getenv("HAPPY_TLS_RELOAD_WITNESS_BINARY"); binary != "" {
			proc = exec.CommandContext(ctx, binary, arguments...)
		}
		out, err := proc.CombinedOutput()
		if (err == nil) != success || !bytes.Contains(out, []byte(want)) {
			t.Fatalf("unexpected wire confirmation: %v, %q", err, out)
		}
	}
	if runtime.GOOS == "linux" {
		apply := func(material []byte, expect [32]byte) (string, error) {
			t.Helper()
			candidate := filepath.Join(dir, "candidate.json")
			if e := os.WriteFile(candidate, material, 0600); e != nil {
				t.Fatal(e)
			}
			arguments := []string{"tls-deploy", "--origin=" + origin, "--input=" + path,
				"--candidate=" + candidate, "--expect-leaf-sha256=" + hex.EncodeToString(expect[:])}
			proc := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, arguments...)...)
			proc.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			if binary := os.Getenv("HAPPY_TLS_RELOAD_WITNESS_BINARY"); binary != "" {
				proc = exec.CommandContext(ctx, binary, arguments...)
			}
			out, e := proc.CombinedOutput()
			return string(out), e
		}
		replace(initial)
		confirm(first, "live-leaf-confirmed "+hex.EncodeToString(first[:]), true)
		confirm(second, "tls_confirm_snapshot_mismatch", false)
		confirm(second, "tls_confirm_leaf_mismatch", false, true)
		reject := func(material []byte, expect [32]byte, code string) {
			t.Helper()
			out, e := apply(material, expect)
			got, readErr := os.ReadFile(path)
			if e == nil || !bytes.Contains([]byte(out), []byte(code)) || readErr != nil || !bytes.Equal(got, initial) {
				t.Fatalf("hook did not safely reject %s: %v, %q", code, e, out)
			}
		}
		reject(updated, second, "tls_deploy_stale")
		reject(foreign, first, "tls_deploy_chain")
		reject(initial, first, "tls_deploy_chain")
		out, e := apply(updated, first)
		if e != nil || !bytes.Contains([]byte(out), []byte("staged-not-confirmed")) {
			t.Fatalf("deployment hook failed: %v, %q", e, out)
		}
	} else {
		replace(updated)
	}
	eventually("new cert active on original HTTPS port", 13*time.Second, func() bool { got, e := fingerprint(); return e == nil && got == second })
	if runtime.GOOS == "linux" {
		confirm(second, "live-leaf-confirmed "+hex.EncodeToString(second[:]), true)
		confirm(second, "live-leaf-confirmed "+hex.EncodeToString(second[:]), true, true)
		t.Log("standalone tls-confirm accepted the new leaf using only the independent CA and digest")
	}
	if conn, observed := observe(); conn != openConn || observed != first {
		t.Fatal("pre-existing HTTPS connection was replaced instead of preserved")
	}
	replace(initial)
	eventually("old certificate rollback rejected", 13*time.Second, func() bool {
		raw, _ := os.ReadFile(logPath)
		return bytes.Count(raw, []byte("management_tls_reload_rejected")) == 2
	})
	if got, e := fingerprint(); e != nil || got != second {
		t.Fatalf("replacement lost: %x %v", got, e)
	}
	t.Logf("same native process served %x then %x; pre-existing authenticated connection and session remained open, unpinned issuer and rollback stayed inactive", first, second)
}

func TestManagementTLSReloadRequiresOptInAndPrivateHealthySnapshot(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "tls.json")
	ca := reloadCA(t, 1)
	initial, old := ca.material(t, 2, time.Now().Add(time.Hour))
	next, fresh := ca.material(t, 3, time.Now().Add(2*time.Hour))
	const origin = "https://localhost:16666"
	if err := os.WriteFile(path, initial, 0600); err != nil {
		t.Fatal(err)
	}
	static, err := core.LoadManagementTLS(path, origin)
	if err != nil {
		t.Fatal(err)
	}
	defer static.Close()
	active, err := core.LoadReloadableManagementTLS(path, origin)
	if err != nil {
		t.Fatal(err)
	}
	defer active.Close()
	check := func(name string, m *core.ManagementTLS, want [32]byte) {
		t.Helper()
		cert, err := m.TLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: "localhost"})
		if err != nil || sha256.Sum256(cert.Certificate[0]) != want {
			t.Fatalf("%s: wrong active certificate: %v", name, err)
		}
	}
	if changed, err := active.Reload(); err != nil || changed {
		t.Fatalf("unchanged input: %v %v", changed, err)
	}
	if err := os.WriteFile(path, []byte(`{"bad":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if changed, err := active.Reload(); err == nil || changed {
		t.Fatalf("invalid input: %v %v", changed, err)
	}
	check("malformed candidate", active, old)
	if err := os.WriteFile(path, next, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if changed, err := active.Reload(); err == nil || changed {
		t.Fatalf("nonprivate input: %v %v", changed, err)
	}
	check("nonprivate candidate", active, old)
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	const parallel = 8
	results := make(chan bool, parallel)
	var readers sync.WaitGroup
	for range parallel {
		readers.Go(func() {
			cert, err := active.TLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: "localhost"})
			if err != nil {
				t.Error(err)
			} else if id := sha256.Sum256(cert.Certificate[0]); id != old && id != fresh {
				t.Error("unexpected certificate during renewal")
			}
		})
		go func() {
			changed, err := active.Reload()
			if err != nil {
				t.Error(err)
			}
			results <- changed
		}()
	}
	writes := 0
	for range parallel {
		if <-results {
			writes++
		}
	}
	readers.Wait()
	if writes != 1 {
		t.Fatalf("private renewal activated %d times, want once", writes)
	}
	check("new private renewal", active, fresh)
	if changed, err := static.Reload(); err == nil || changed {
		t.Fatalf("reload without opt-in: %v %v", changed, err)
	}
	check("unchanged default", static, old)
	active.Close()
	if changed, err := active.Reload(); err == nil || changed {
		t.Fatalf("reload after close: %v %v", changed, err)
	}
}
