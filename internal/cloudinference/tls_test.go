package cloudinference

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func localCertificate(t *testing.T, name string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, roots
}

func TestFixedTransportVerifiedTLSAndNoRedirectWithOwnedAdapter(t *testing.T) {
	for _, tc := range []struct {
		name, certificateName string
		redirect, expectOK    bool
		expectedCalls         int32
	}{
		{"ordinary verified response", host, false, true, 1},
		{"trusted wrong identity", "unrelated.invalid", false, false, 0},
		{"redirect is not followed", host, true, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			cert, roots := localCertificate(t, tc.certificateName)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.Host != host || r.URL.Path != "/v1/responses" || r.TLS == nil || r.TLS.ServerName != host {
					t.Error("unexpected destination contract")
				}
				if tc.redirect {
					http.Redirect(w, r, "/other", http.StatusSeeOther)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(completeResponse("owned fixture only")))
			}))
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
			server.StartTLS()
			defer server.Close()
			client := fixedClient()
			tr := client.Transport.(*http.Transport)
			if tr.Proxy != nil || tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.ServerName != host || !tr.DisableKeepAlives {
				t.Fatal("unsafe production TLS transport")
			}
			// The fixture replaces only how the fixed address reaches the owned
			// listener and its trust roots; TLS hostname/redirect checks remain.
			tr.TLSClientConfig.RootCAs = roots
			tr.DialContext = func(ctx context.Context, _ string, target string) (net.Conn, error) {
				if target != address {
					t.Fatal("unexpected fixture dial")
				}
				return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
			}
			got, err := newProvider([]byte(dummy), client).Ask(context.Background(), "exact approved prompt")
			if tc.expectOK && (err != nil || got != "owned fixture only") || !tc.expectOK && (err == nil || got != "") || hits.Load() != tc.expectedCalls {
				t.Fatalf("fixture result mismatch: %v, hits=%d", err, hits.Load())
			}
		})
	}
}
