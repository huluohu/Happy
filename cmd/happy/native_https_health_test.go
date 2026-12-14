package main

import (
	"crypto/tls"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"happy.local/happy/internal/core"
)

func TestNativeHTTPSHealthUsesOnlyThePrivateCA(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	bundle, anchor, _ := nativeManagementTLSFixture(t, dir, true)
	ca := filepath.Join(dir, "management-ca.pem")
	if e := os.Rename(anchor, ca); e != nil {
		t.Fatal(e)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.URL.Path != "/health/ready" || r.Method != "GET" {
			t.Error("unexpected probe")
		}
		_, _ = w.Write([]byte(`{"status":"ready"}`))
	}))
	defer server.Close()
	address := server.Listener.Addr().String()
	profile, e := core.LoadManagementTLS(bundle, "https://"+address)
	if e != nil {
		t.Fatal(e)
	}
	defer profile.Close()
	server.TLS = profile.TLSConfig()
	pair, e := server.TLS.GetCertificate(&tls.ClientHelloInfo{})
	if e != nil {
		t.Fatal(e)
	}
	server.TLS.Certificates = []tls.Certificate{*pair}
	server.StartTLS()
	// Only the running listener retains the synthetic key, not the probe.
	if e = os.Remove(bundle); e != nil {
		t.Fatal(e)
	}
	if e = checkNativeHTTPS(dir, address); e != nil {
		t.Fatal(e)
	}
	if os.Chmod(ca, 0644) != nil || checkNativeHTTPS(dir, address) == nil {
		t.Fatal("public mode admitted")
	}
	if os.Chmod(ca, 0600) != nil || os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), 0600) != nil || checkNativeHTTPS(dir, address) == nil {
		t.Fatal("leaf-only trust admitted")
	}
	if os.Remove(ca) != nil || checkNativeHTTPS(dir, address) == nil {
		t.Fatal("probe fell back to system roots")
	}
}
