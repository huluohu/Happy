package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func nativeDLNAPlayerFixture(t *testing.T, binary string) *fileServerFixture {
	t.Helper()
	f, _ := nativeDLNAPlayerFixtureMode(t, binary, false)
	return f
}
func nativeDLNAPlayerFixtureMode(t *testing.T, binary string, folder bool) (*fileServerFixture, func()) {
	t.Helper()
	return nativeDLNAPlayerFixtureAt(t, binary, folder, filepath.Join(t.TempDir(), "private"), "")
}

func nativeDLNAPlayerFixtureAt(t *testing.T, binary string, folder bool, data, userFilesMount string) (*fileServerFixture, func()) {
	t.Helper()
	return nativeDLNAPlayerFixtureWithProfile(t, binary, folder, data, userFilesMount, false)
}

func nativeDLNAPlayerFixtureWithProfile(t *testing.T, binary string, folder bool, data, userFilesMount string, mountedMedia bool, afterStop ...func(int)) (*fileServerFixture, func()) {
	t.Helper()
	if err := os.Mkdir(data, 0700); err != nil {
		t.Fatal(err)
	}
	policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned DLNA fixture","license":"CC0 test fixture","entries":["blocked synthetic password"]}`))
	if err != nil {
		t.Fatal(err)
	}
	local, err := core.OpenLocalIdentity(filepath.Join(data, "state.json"), policy)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "fixture-owner", DisplayName: "Owned DLNA"}, "synthetic enrolled server fixture")
	if err == nil {
		_, err = local.Execute(scope.ID, true)
	}
	local.Close()
	if err != nil {
		t.Fatal(err)
	}
	if folder {
		input := filepath.Join(data, "folder-owner.json")
		if err := os.WriteFile(input, []byte(`{"username":"fixture-owner","password":"synthetic enrolled server fixture"}`), 0600); err != nil {
			t.Fatal(err)
		}
		owner, err := core.OpenLocalIdentity(filepath.Join(data, "state.json"), nil)
		if err != nil {
			t.Fatal(err)
		}
		confirm := func(core.LocalFolderEnrollmentPlan) bool { return true }
		if userFilesMount == "" {
			err = owner.EnrollOwnedFolders(t.Context(), input, confirm)
		} else if mountedMedia {
			err = owner.EnrollOwnedFoldersWithMountedMedia(t.Context(), input, userFilesMount, func(plan core.LocalFolderEnrollmentPlan) bool {
				return plan.MediaRoot == userFilesMount && plan.MediaProfile == "mounted-media-v1"
			})
		} else {
			err = owner.EnrollOwnedFoldersOnMount(t.Context(), input, userFilesMount, confirm)
		}
		owner.Close()
		if err != nil {
			t.Fatal(err)
		}
		if err = os.Remove(input); err != nil {
			t.Fatal(err)
		}
	}
	makeKey := func() *ecdsa.PrivateKey {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	now := time.Now()
	from, until := now.Add(-time.Minute), now.Add(time.Hour)
	caKey, leafKey := makeKey(), makeKey()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: from, NotAfter: until,
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	caBytes, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(caBytes)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"localhost"}, NotBefore: from,
		NotAfter: until, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafBytes, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyBytes, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafBytes}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caBytes})...)
	tlsConfig, err := json.Marshal(map[string]string{
		"certificatePEM": string(chain),
		"privateKeyPEM":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes})),
	})
	if err != nil {
		t.Fatal(err)
	}
	tlsPath := filepath.Join(data, "tls.json")
	if err = os.WriteFile(tlsPath, tlsConfig, 0600); err != nil {
		t.Fatal(err)
	}
	clear(tlsConfig)
	clear(keyBytes)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	_, portString, err := net.SplitHostPort(address)
	if err != nil || port == 0 {
		t.Fatal("could not reserve private management port", err)
	}
	origin := "https://localhost:" + portString
	limit := 30 * time.Second
	if folder {
		limit = 60 * time.Second
	}
	if mountedMedia {
		limit = 100 * time.Second
	}
	ctx, cancel := context.WithTimeout(t.Context(), limit)
	t.Cleanup(cancel)
	log, err := os.OpenFile(filepath.Join(data, "native-process.log"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	var cmd *exec.Cmd
	stop := func() {
		if cmd == nil {
			return
		}
		_ = cmd.Process.Signal(os.Interrupt)
		_ = cmd.Wait()
		cmd = nil
	}
	t.Cleanup(func() {
		stop()
		if t.Failed() {
			if raw, err := os.ReadFile(log.Name()); err == nil {
				t.Logf("native Happy: %s", raw)
			}
		}
	})
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost"},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", address)
		}}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	f := &fileServerFixture{nativeOrigin: origin, nativeClient: client, nativePID: func() int { return cmd.Process.Pid }}
	restart := func() {
		pid := 0
		if cmd != nil {
			pid = cmd.Process.Pid
		}
		stop()
		transport.CloseIdleConnections()
		if pid != 0 && len(afterStop) > 0 {
			afterStop[0](pid)
		}
		cmd = exec.CommandContext(ctx, binary, "--data="+data, "--listen="+address,
			"--management-origin="+origin, "--management-tls-input="+tlsPath)
		cmd.Stdout, cmd.Stderr = log, log
		if err := cmd.Start(); err != nil {
			cmd = nil
			t.Fatal(err)
		}
		deadline := time.Now().Add(6 * time.Second)
		for {
			response, err := client.Get(origin + "/api/auth/mode")
			if err == nil {
				response.Body.Close()
				if response.StatusCode == 200 {
					break
				}
			}
			if time.Now().After(deadline) {
				t.Fatal("native management HTTPS was not ready", err)
			}
			time.Sleep(30 * time.Millisecond)
		}
		f.login(t, "fixture-owner")
	}
	restart()
	return f, restart
}
