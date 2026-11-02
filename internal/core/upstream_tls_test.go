package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func tlsFixture(t *testing.T, expired bool) *httptest.Server {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	end := time.Now().Add(time.Hour)
	if expired {
		end = time.Now().Add(-time.Hour)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: end, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"test.invalid"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "verified-tls "+r.URL.RequestURI()) }))
	up.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	up.StartTLS()
	t.Cleanup(up.Close)
	return up
}
func rootPEM(up *httptest.Server) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw}))
}
func TestHTTPSUpstreamVerifiesTrustNameAndPersists(t *testing.T) {
	up := tlsFixture(t, false)
	path := filepath.Join(t.TempDir(), "state.json")
	g, _ := Open(path)
	s := Spec{Kind: "http", Name: "tls", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "https://"), Enabled: true, UpstreamScheme: "https"}
	_, e := g.Preview(owner, s)
	code(t, e, "tls_target_unverified")
	s.TLSRootPEM = rootPEM(up)
	s.TLSServerName = "wrong.invalid"
	_, e = g.Preview(owner, s)
	code(t, e, "tls_target_unverified")
	s.TLSServerName = "test.invalid"
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, p.ID, "tls-start"); e != nil {
		t.Fatal(e)
	}
	res, e := http.Get("http://" + s.Listen + "/album?q=1")
	if e != nil {
		t.Fatal(e)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(b) != "verified-tls /album?q=1" {
		t.Fatal(string(b))
	}
	changed := s
	changed.TLSServerName = "127.0.0.1"
	_, e = g.Preview(owner, changed)
	code(t, e, "tls_policy_change_requires_restart")
	g.Close()
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	res, e = http.Get("http://" + s.Listen + "/restart")
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatal(res.Status)
	}
}
func TestTLSExpiredCertAndPrivatePEMInPublicRootsAreRejected(t *testing.T) {
	up := tlsFixture(t, true)
	g := openTest(t)
	s := Spec{Kind: "http", Name: "expired", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "https://"), Enabled: true, UpstreamScheme: "https", TLSRootPEM: rootPEM(up)}
	_, e := g.Preview(owner, s)
	code(t, e, "tls_target_unverified")
	s.TLSRootPEM += "\n-----BEGIN PRIVATE KEY-----\nYWJj\n-----END PRIVATE KEY-----\n"
	_, e = g.Preview(owner, s)
	code(t, e, "invalid_tls_roots")
}

func TestPublicTrustFieldRejectsNonCertificateText(t *testing.T) {
	up := tlsFixture(t, false)
	s := Spec{Kind: "http", Name: "public-only", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "https://"), UpstreamScheme: "https", TLSRootPEM: "not-a-certificate\n" + rootPEM(up)}
	g := openTest(t)
	_, e := g.Preview(owner, s)
	code(t, e, "invalid_tls_roots")
}
