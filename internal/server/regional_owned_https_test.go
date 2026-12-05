package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Each invocation uses its own CA. Owned providers and Happy's two management
// lifetimes share only this test-local trust, not a global test key or DNS.
func newOwnedRegionalHTTPS(t *testing.T, owned bool) func(http.Handler) *httptest.Server {
	t.Helper()
	if !owned {
		return httptest.NewTLSServer
	}
	key := func() *ecdsa.PrivateKey {
		t.Helper()
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		return k
	}
	authority, tlsKey := key(), key()
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Happy isolated provider test CA"},
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Happy owned loopback peers"},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		NotBefore: root.NotBefore, NotAfter: root.NotAfter}
	ca, e := x509.CreateCertificate(rand.Reader, root, root, &authority.PublicKey, authority)
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.CreateCertificate(rand.Reader, leaf, root, &tlsKey.PublicKey, authority)
	if e != nil {
		t.Fatal(e)
	}
	issuer, e := x509.ParseCertificate(ca)
	if e != nil {
		t.Fatal(e)
	}
	trust := x509.NewCertPool()
	trust.AddCert(issuer)
	return func(h http.Handler) *httptest.Server {
		s := httptest.NewUnstartedServer(h)
		s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der, ca}, PrivateKey: tlsKey}}, MinVersion: tls.VersionTLS12}
		s.StartTLS()
		s.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs = trust
		return s
	}
}
