//go:build happy_owned_tls_test

package ddnscloudflare

import (
	"context"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOwnedBridgeUsesOriginalOfficialProtocol(t *testing.T) {
	calls := 0
	_, s := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Host != "api.cloudflare.com" || r.TLS.ServerName != "api.cloudflare.com" || r.URL.Path != "/client/v4/zones/"+record.ZoneID+"/dns_records/"+record.RecordID || r.Header.Get("Authorization") != "Bearer "+testToken {
			t.Error("official binding lost")
		}
		fmt.Fprint(w, envelope(record, "192.0.2.1"))
	})
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.TLS.Certificates[0].Certificate[0]})
	c, e := New(testToken)
	if e != nil {
		t.Fatal(e)
	}
	defer c.CloseIdleConnections()
	if e = BindOwnedTLSFixtureForTest(c, s.Listener.Addr().String(), ca); e != nil {
		t.Fatal("valid owned bridge rejected", e)
	}
	got, e := c.Read(context.Background(), record)
	if e != nil || got.Content != "192.0.2.1" || calls != 1 {
		t.Fatalf("read failed: %v calls=%d", e, calls)
	}
}
func TestOwnedBridgeRejectsUntrustedRoutes(t *testing.T) {
	_, server := fixture(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected request") })
	trust := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.TLS.Certificates[0].Certificate[0]})
	for _, address := range []string{"localhost:8443", "127.0.0.2:8443", "0.0.0.0:8443", "127.0.0.1:443", "127.0.0.1:08443", "127.0.0.1:65536", "[::1]:8443"} {
		c, _ := New(testToken)
		if BindOwnedTLSFixtureForTest(c, address, trust) == nil {
			t.Fatal("accepted invalid route")
		}
		c.CloseIdleConnections()
	}
}

func TestOwnedBridgeDoesNotDisableTLSVerification(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("wrong SAN reached handler") }))
	defer s.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.TLS.Certificates[0].Certificate[0]})
	c, _ := New(testToken)
	defer c.CloseIdleConnections()
	if e := BindOwnedTLSFixtureForTest(c, s.Listener.Addr().String(), ca); e != nil {
		t.Fatal(e)
	}
	if _, e := c.Read(context.Background(), record); e != ErrRead {
		t.Fatal("wrong SAN was not safely refused")
	}
}
