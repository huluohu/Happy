package core

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"happy.local/happy/internal/managementorigin"
)

// ConfirmLoopbackManagementTLS makes a single fresh TLS handshake to the local
// native port. The private input nominates the trust anchor and must already
// contain the explicitly requested leaf. Nothing is installed or written.
func ConfirmLoopbackManagementTLS(parent context.Context, origin, path, expected string) error {
	u, want, err := tlsConfirmInputs(parent, origin, path, expected)
	if err != nil {
		return err
	}
	raw, err := readLocalPrivateInput(path, 96<<10)
	if err != nil {
		return fail("tls_confirm_input")
	}
	defer clear(raw)
	_, key, chain, err := managementTLSMaterial(raw, u.Hostname())
	clear(key)
	if err != nil {
		return fail("tls_confirm_input")
	}
	if _, _, err = managementTLSChain(chain, u.Hostname(), time.Now()); err != nil {
		return fail("tls_confirm_input")
	}
	if sha256.Sum256(chain[0].Raw) != want {
		return fail("tls_confirm_snapshot_mismatch")
	}

	return confirmLoopbackManagementLeaf(parent, u, chain[len(chain)-1], want)
}

// ConfirmLoopbackManagementTLSPublic uses only a separately trusted CA and
// reviewed leaf digest. It does not open the installation's private key.
func ConfirmLoopbackManagementTLSPublic(parent context.Context, origin, path, expected string) error {
	u, want, err := tlsConfirmInputs(parent, origin, path, expected)
	if err != nil {
		return err
	}
	raw, err := readLocalPrivateInput(path, 32<<10)
	if err != nil {
		return fail("tls_confirm_input")
	}
	certs, err := parsePublicCertificates(raw)
	if err != nil || len(certs) != 1 || !certs[0].BasicConstraintsValid || !certs[0].IsCA ||
		(certs[0].KeyUsage != 0 && certs[0].KeyUsage&x509.KeyUsageCertSign == 0) {
		return fail("tls_confirm_input")
	}
	return confirmLoopbackManagementLeaf(parent, u, certs[0], want)
}

func tlsConfirmInputs(parent context.Context, origin, path, expected string) (*url.URL, [32]byte, error) {
	u, err := managementorigin.Parse(origin)
	if err != nil || parent == nil || parent.Err() != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path ||
		path == "/" || len(expected) != 64 || expected != strings.ToLower(expected) {
		return nil, [32]byte{}, fail("tls_confirm_input")
	}
	digest, err := hex.DecodeString(expected)
	if err != nil {
		return nil, [32]byte{}, fail("tls_confirm_input")
	}
	return u, [32]byte(digest), nil
}

func confirmLoopbackManagementLeaf(parent context.Context, u *url.URL, ca *x509.Certificate, want [32]byte) error {
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return confirmLoopbackManagementLeafWithRoots(parent, u, roots, want)
}

func confirmLoopbackManagementLeafWithRoots(parent context.Context, u *url.URL, roots *x509.CertPool, want [32]byte) error {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	dialer := tls.Dialer{Config: &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: u.Hostname(),
		// A resumed handshake might omit the certificate. Do not use a cache.
		SessionTicketsDisabled: true,
	}}
	c, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", u.Port()))
	if err != nil {
		return fail("tls_confirm_handshake")
	}
	defer c.Close()
	s := c.(*tls.Conn).ConnectionState()
	if s.DidResume || len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 {
		return fail("tls_confirm_handshake")
	}
	if sha256.Sum256(s.PeerCertificates[0].Raw) != want {
		return fail("tls_confirm_leaf_mismatch")
	}
	return nil
}
