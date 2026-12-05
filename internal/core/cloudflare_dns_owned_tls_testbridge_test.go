//go:build happy_owned_tls_test

package core

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestOwnedBridgeLoadsRealSealedSnapshot(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("loader unexpectedly performed network") }))
	defer s.Close()
	trust := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.TLS.Certificates[0].Certificate[0]})
	p := dnsPrivateFile(t, dnsCredentialDocument("home-dns", dnsSyntheticZone, dnsSyntheticToken))
	c, e := LoadOwnedCloudflareDNSCredentialsForTest(p, s.Listener.Addr().String(), trust)
	if e != nil {
		t.Fatal("valid private loader bridge rejected", e)
	}
	defer c.Close()
	h, inc, e := c.resolveCloudflareDNSCredential(context.Background(), "home-dns", dnsSyntheticZone)
	if e != nil || h == nil || len(inc) != 48 {
		t.Fatal("lost sealed loader contract")
	}
	if e = os.WriteFile(p, []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	_, inc2, e := c.resolveCloudflareDNSCredential(context.Background(), "home-dns", dnsSyntheticZone)
	if e != nil || inc != inc2 {
		t.Fatal("reread credential file")
	}
	c.Close()
	if _, _, e = c.resolveCloudflareDNSCredential(context.Background(), "home-dns", dnsSyntheticZone); e == nil {
		t.Fatal("Close bypass")
	}
}
func TestOwnedBridgePreservesPrivateFileValidation(t *testing.T) {
	p := dnsPrivateFile(t, dnsCredentialDocument("home-dns", dnsSyntheticZone, dnsSyntheticToken))
	if e := os.Chmod(p, 0644); e != nil {
		t.Fatal(e)
	}
	if c, e := LoadOwnedCloudflareDNSCredentialsForTest(p, "127.0.0.1:8443", []byte("invalid")); e == nil || c != nil {
		t.Fatal("unsafe file accepted")
	}
}
