package main

import (
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestManagementHTTPSProbeVerifiesCAAndAuthority(t *testing.T) {
	var host string
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host = r.Host
		if r.URL.Path != "/health/ready" {
			t.Error(r.URL.Path)
		}
		w.Write([]byte(`{"status":"ready"}`))
	}))
	defer s.Close()
	addr := s.Listener.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	origin := "https://example.com:" + port
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if e := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); e != nil {
		t.Fatal(e)
	}
	if e := checkManagementHTTPS(addr, origin, ca); e != nil {
		t.Fatal(e)
	}
	if host != "example.com:"+port {
		t.Fatal(host)
	}
	if e := checkManagementHTTPS(addr, origin, ""); e == nil {
		t.Fatal("untrusted accepted")
	}
	if e := checkManagementHTTPS(addr, "https://evil.test:"+port, ca); e == nil {
		t.Fatal("wrong SAN accepted")
	}
}
