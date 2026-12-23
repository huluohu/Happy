package firstrun

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"happy.local/happy/internal/core"
)

// privateTempDir is a temp directory the product would accept as an
// application directory: private to its owner, never world-readable.
func privateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	return dir
}

func generatedPair(t *testing.T, bundle []byte) (leaf, authority *x509.Certificate) {
	t.Helper()
	var input struct {
		CertificatePEM string `json:"certificatePEM"`
		PrivateKeyPEM  string `json:"privateKeyPEM"`
	}
	if e := json.Unmarshal(bundle, &input); e != nil || input.CertificatePEM == "" || input.PrivateKeyPEM == "" {
		t.Fatalf("bundle = %v", e)
	}
	rest := []byte(input.CertificatePEM)
	var chain []*x509.Certificate
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			t.Fatalf("bundle holds %q", block)
		}
		certificate, e := x509.ParseCertificate(block.Bytes)
		if e != nil {
			t.Fatal(e)
		}
		chain = append(chain, certificate)
	}
	if len(chain) != 2 {
		t.Fatalf("chain length = %d", len(chain))
	}
	return chain[0], chain[1]
}

func generatedCAPEM(t *testing.T, caPEM []byte) *x509.Certificate {
	t.Helper()
	block, rest := pem.Decode(caPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("CA PEM is not exactly one certificate")
	}
	authority, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	return authority
}

func TestGeneratedBundleLoadsForOrigin(t *testing.T) {
	now := time.Now()
	for _, origin := range []string{"https://localhost:16666", "https://127.0.0.1:16666", "https://happy.example.test:16666"} {
		bundle, caPEM, e := GenerateManagementTLS(origin, now)
		if e != nil {
			t.Fatalf("%s: %v", origin, e)
		}
		path := filepath.Join(privateTempDir(t), "management-tls.json")
		if e = os.WriteFile(path, bundle, 0600); e != nil {
			t.Fatal(e)
		}
		profile, e := core.LoadManagementTLS(path, origin)
		if e != nil {
			t.Fatalf("%s: %v", origin, e)
		}
		profile.Close()
		_, bundled := generatedPair(t, bundle)
		if authority := generatedCAPEM(t, caPEM); !bytes.Equal(authority.Raw, bundled.Raw) {
			t.Fatalf("%s: CA PEM differs from the bundled CA", origin)
		}
	}
}

func TestGeneratedBundleCarriesExactSAN(t *testing.T) {
	now := time.Now()
	loopback := net.ParseIP("127.0.0.1")
	leaf := func(origin string) *x509.Certificate {
		bundle, _, e := GenerateManagementTLS(origin, now)
		if e != nil {
			t.Fatal(e)
		}
		server, authority := generatedPair(t, bundle)
		if !authority.IsCA || authority.CheckSignatureFrom(authority) != nil || server.CheckSignatureFrom(authority) != nil {
			t.Fatalf("%s: chain does not verify", origin)
		}
		if server.IsCA || !server.BasicConstraintsValid || server.KeyUsage != x509.KeyUsageDigitalSignature || len(server.ExtKeyUsage) != 1 || server.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
			t.Fatalf("%s: leaf is not a plain server certificate", origin)
		}
		if lifetime := server.NotAfter.Sub(now); lifetime > 830*24*time.Hour || lifetime < 800*24*time.Hour {
			t.Fatalf("%s: leaf lifetime = %v", origin, lifetime)
		}
		return server
	}
	local := leaf("https://localhost:16666")
	if len(local.DNSNames) != 1 || local.DNSNames[0] != "localhost" || len(local.IPAddresses) != 1 || !local.IPAddresses[0].Equal(loopback) {
		t.Fatalf("localhost SAN = %v %v", local.DNSNames, local.IPAddresses)
	}
	ip := leaf("https://127.0.0.1:16666")
	if len(ip.DNSNames) != 0 || len(ip.IPAddresses) != 1 || !ip.IPAddresses[0].Equal(loopback) {
		t.Fatalf("loopback SAN = %v %v", ip.DNSNames, ip.IPAddresses)
	}
	named := leaf("https://happy.example.test:16666")
	if len(named.DNSNames) != 1 || named.DNSNames[0] != "happy.example.test" || len(named.IPAddresses) != 0 {
		t.Fatalf("named SAN = %v %v", named.DNSNames, named.IPAddresses)
	}
}

func TestGeneratedBundleRefusesInvalidOrigin(t *testing.T) {
	for _, origin := range []string{"", "http://localhost:16666", "https://localhost", "https://localhost:443", "https://LOCALHOST:16666", "https://localhost:16666/", "https://[::1]:16666"} {
		if _, _, e := GenerateManagementTLS(origin, time.Now()); e == nil || e.Error() != "first_run_origin_invalid" {
			t.Fatalf("%q accepted: %v", origin, e)
		}
	}
}

func TestGeneratedBundleIsNeverReused(t *testing.T) {
	first, firstCA, e := GenerateManagementTLS("https://localhost:16666", time.Now())
	if e != nil {
		t.Fatal(e)
	}
	second, secondCA, e := GenerateManagementTLS("https://localhost:16666", time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Equal(first, second) || bytes.Equal(firstCA, secondCA) {
		t.Fatal("two runs produced identical material")
	}
}

// Strict validators (OpenSSL's X509_V_FLAG_X509_STRICT, the default ssl
// context of Python 3.13) refuse a CA without a Subject Key Identifier and a
// leaf without an Authority Key Identifier that names its CA.
func TestGeneratedChainCarriesKeyIdentifiers(t *testing.T) {
	bundle, caPEM, e := GenerateManagementTLS("https://localhost:16666", time.Now())
	if e != nil {
		t.Fatal(e)
	}
	server, bundled := generatedPair(t, bundle)
	authority := generatedCAPEM(t, caPEM)
	if len(authority.SubjectKeyId) == 0 || !bytes.Equal(authority.SubjectKeyId, bundled.SubjectKeyId) {
		t.Fatal("CA has no Subject Key Identifier")
	}
	if len(authority.AuthorityKeyId) == 0 || !bytes.Equal(authority.AuthorityKeyId, authority.SubjectKeyId) {
		t.Fatal("self-signed CA does not name its own key")
	}
	if !bytes.Equal(server.AuthorityKeyId, authority.SubjectKeyId) {
		t.Fatalf("leaf authority identifier %x does not name the CA %x", server.AuthorityKeyId, authority.SubjectKeyId)
	}
	if len(server.SubjectKeyId) == 0 || bytes.Equal(server.SubjectKeyId, authority.SubjectKeyId) {
		t.Fatal("leaf key identifier is missing or shared with the CA")
	}
	if !authority.BasicConstraintsValid || authority.KeyUsage != x509.KeyUsageCertSign || server.IsCA {
		t.Fatalf("unexpected constraints: CA %v/%v, leaf CA=%v", authority.BasicConstraintsValid, authority.KeyUsage, server.IsCA)
	}
	roots := x509.NewCertPool()
	roots.AddCert(authority)
	if _, e := server.Verify(x509.VerifyOptions{DNSName: "localhost", Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); e != nil {
		t.Fatal(e)
	}
}
