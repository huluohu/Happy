//go:build happy_owned_tls_test

package core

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
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAutoManualOwnedTLSReadRace(t *testing.T)        { autoManualOwnedTLSRead(t, false) }
func TestAutoManualOwnedTLSDurableReadRace(t *testing.T) { autoManualOwnedTLSRead(t, true) }
func autoManualOwnedTLSRead(t *testing.T, durable bool) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var gets, patches atomic.Int32
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(23), DNSNames: []string{"api.cloudflare.com"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "api.cloudflare.com" || r.TLS == nil || r.TLS.ServerName != "api.cloudflare.com" || r.URL.Path != "/client/v4/zones/"+strings.Repeat("a", 32)+"/dns_records/"+strings.Repeat("b", 32) || r.Header.Get("Authorization") != "Bearer "+dnsSyntheticToken {
			t.Error("official route/TLS/custody mismatch")
			w.WriteHeader(400)
			return
		}
		if r.Method == "PATCH" {
			patches.Add(1)
			t.Error("unexpected PATCH")
			w.WriteHeader(400)
			return
		}
		if r.Method != "GET" {
			t.Error("unexpected method")
			w.WriteHeader(400)
			return
		}
		gets.Add(1)
		close(entered)
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "messages": []any{}, "result": map[string]any{"id": strings.Repeat("b", 32), "name": "home.example", "type": "A", "content": "192.0.2.1", "proxied": false, "ttl": 300}})
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	srv.Config.ReadTimeout = 2 * time.Second
	srv.StartTLS()
	defer srv.Close()
	g, _ := autoFormalGateway(t)
	p, e := g.AuthenticateIdentity("auto-owner", localSyntheticPassword, "owned-tls-auto")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	c, e := LoadOwnedCloudflareDNSCredentialsForTest(dnsPrivateFile(t, dnsCredentialDocument("home-dns", dnsSyntheticZone, dnsSyntheticToken)), srv.Listener.Addr().String(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if e = g.ConfigureCloudflareDNS(c); e != nil {
		t.Fatal(e)
	}
	plan, e := g.Preview(p, cloudflareConfigSpec())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "tls-config"); e != nil {
		t.Fatal(e)
	}
	a, _, _, _ := autoPopulated(t, g, false)
	done := make(chan error, 1)
	go func() { _, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true); done <- e }()
	select {
	case <-entered:
	case e := <-done:
		t.Fatal("GET not reached", e)
	case <-time.After(time.Second):
		t.Fatal("TLS GET not reached")
	}
	start := time.Now()
	if durable {
		g.mu.Lock()
		_, e = g.commitAutoReplacementLocked(a)
		g.mu.Unlock()
		if e != nil {
			t.Fatal(e)
		}
	} else {
		autoManualPublishValidatedFixture(t, g, a)
	}
	t.Logf("auto publish durable=%v elapsed=%s", durable, time.Since(start))
	close(release)
	select {
	case e := <-done:
		if e == nil || e.Error() != "cloudflare_dns_unknown_fenced" {
			t.Errorf("GET published blocked review: %v", e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("GET did not finish")
	}
	if gets.Load() != 1 || patches.Load() != 0 {
		t.Fatal("unexpected provider effects")
	}
	checkStart := time.Now()
	if _, e = g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true); e == nil || e.Error() != "cloudflare_dns_unknown_fenced" {
		t.Fatal("subsequent fence lost", e)
	}
	t.Logf("strict admission check elapsed=%s", time.Since(checkStart))
	if gets.Load() != 1 {
		t.Fatal("fenced target read again")
	}
}
