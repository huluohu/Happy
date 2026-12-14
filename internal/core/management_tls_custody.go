package core

import (
	"crypto/tls"
	"crypto/x509"
	"path/filepath"
)

// VerifyPrivateTrustCA verifies the exact certificate held by this TLS
// profile. It does no network I/O and never reloads the bundle from disk.
func (m *ManagementTLS) VerifyPrivateTrustCA(path string) error {
	bad := func() error { return fail("management_tls_trust_invalid") }
	if m == nil || m.host != "127.0.0.1" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return bad()
	}
	roots, err := LoadPrivateManagementCA(path)
	if err != nil {
		return bad()
	}
	material, err := m.TLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: m.host})
	if err != nil || material == nil || len(material.Certificate) == 0 {
		return bad()
	}
	leaf, err := x509.ParseCertificate(material.Certificate[0])
	if err != nil || leaf.IsCA || (leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0) {
		return bad()
	}
	intermediates := x509.NewCertPool()
	for _, encoded := range material.Certificate[1:] {
		cert, err := x509.ParseCertificate(encoded)
		if err != nil {
			return bad()
		}
		intermediates.AddCert(cert)
	}
	if _, err = leaf.Verify(x509.VerifyOptions{
		DNSName: m.host, Roots: roots, Intermediates: intermediates,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return bad()
	}
	return nil
}

// LoadPrivateManagementCA admits only private CA anchors. The dedicated
// systemd health probe never needs a server bundle or a fallback trust store.
func LoadPrivateManagementCA(path string) (*x509.CertPool, error) {
	bad := func() error { return fail("management_tls_trust_invalid") }
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, bad()
	}
	raw, err := readLocalPrivateInput(path, 64<<10)
	if err != nil {
		return nil, bad()
	}
	anchors, err := parsePublicCertificates(raw)
	if err != nil || len(anchors) == 0 {
		return nil, bad()
	}
	roots := x509.NewCertPool()
	for _, anchor := range anchors {
		if !anchor.BasicConstraintsValid || !anchor.IsCA ||
			(anchor.KeyUsage != 0 && anchor.KeyUsage&x509.KeyUsageCertSign == 0) {
			return nil, bad()
		}
		roots.AddCert(anchor)
	}
	return roots, nil
}
