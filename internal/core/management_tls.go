package core

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"sync"
	"time"

	"happy.local/happy/internal/acmeissuer"
	"happy.local/happy/internal/managementorigin"
)

// ManagementTLS holds only an opaque reference to sealed key material.
// The fixed HTTPS host is immutable, including during optional renewal reload.
type ManagementTLS struct {
	mu               sync.RWMutex
	reloadMu         sync.Mutex
	provider         *frontendTLSProvider
	id, host, origin string
	binding          frontendTLSMaterialBinding
	closed           bool

	// source is accessible to the explicitly opted-in local operator only.
	source            string
	anchor            [32]byte
	last              [32]byte
	leaf              [32]byte
	expiry            time.Time
	approvedLeaf      *[32]byte
	rotationNotBefore time.Time
}

func (*ManagementTLS) Format(s fmt.State, _ rune)   { io.WriteString(s, "[private management TLS]") }
func (*ManagementTLS) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

func LoadManagementTLS(path, origin string) (*ManagementTLS, error) {
	return loadManagementTLS(path, origin, "", nil)
}

func LoadReloadableManagementTLS(path, origin string) (*ManagementTLS, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fail("management_tls_reload_input")
	}
	return loadManagementTLS(path, origin, path, nil)
}

// LoadScheduledManagementTLS admits only the operator's exact transition.
func LoadScheduledManagementTLS(path, origin, current, next string) (*ManagementTLS, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path ||
		!validWOLHex(current, 64) || !validWOLHex(next, 64) || current == next {
		return nil, fail("management_tls_rotation_input")
	}
	oldRaw, _ := hex.DecodeString(current)
	nextRaw, _ := hex.DecodeString(next)
	allowed := [2][32]byte{[32]byte(oldRaw), [32]byte(nextRaw)}
	return loadManagementTLS(path, origin, path, &allowed)
}

func loadManagementTLS(path, origin, source string, allowed *[2][32]byte) (*ManagementTLS, error) {
	raw, e := readLocalPrivateInput(path, 96<<10)
	if e != nil {
		return nil, fail("management_tls_unavailable")
	}
	defer clear(raw)
	m, e := initializeManagementTLS(raw, origin, source, time.Now())
	if e != nil || allowed == nil {
		return m, e
	}
	_, key, chain, e := managementTLSMaterial(raw, m.host)
	clear(key)
	if e != nil {
		m.Close()
		return nil, e
	}
	leaf := sha256.Sum256(chain[0].Raw)
	if leaf != allowed[0] && leaf != allowed[1] {
		m.Close()
		return nil, fail("management_tls_rotation_leaf")
	}
	if leaf == allowed[0] {
		window := observedCertificateRenewalWindow(chain[0], time.Now())
		if window == nil {
			m.Close()
			return nil, fail("management_tls_rotation_window")
		}
		m.rotationNotBefore = window.StartsAt
	}
	m.approvedLeaf = &allowed[1]
	return m, nil
}

func parseManagementTLS(raw []byte, origin string, now time.Time) (*ManagementTLS, error) {
	return initializeManagementTLS(raw, origin, "", now)
}

func initializeManagementTLS(raw []byte, origin, source string, now time.Time) (*ManagementTLS, error) {
	u, e := managementorigin.Parse(origin)
	if e != nil {
		return nil, fail("management_tls_invalid")
	}
	cert, key, chain, e := managementTLSMaterial(raw, u.Hostname())
	if e != nil {
		return nil, e
	}
	defer clear(key)
	m := &ManagementTLS{host: u.Hostname(), origin: origin, source: source, binding: frontendTLSMaterialBinding{Owner: "native-management", Certificate: "management-tls", Revision: 1}}
	if source != "" {
		m.anchor, m.expiry, e = managementTLSChain(chain, m.host, now)
		if e != nil {
			return nil, e
		}
		m.last = sha256.Sum256(raw)
		m.leaf = sha256.Sum256(chain[0].Raw)
	}
	p, e := newFrontendTLSProvider()
	if e != nil {
		return nil, fail("management_tls_invalid")
	}
	material, e := p.stage(m.binding, cert, key, now)
	if e == nil {
		e = p.activate(material.ID, m.binding, now)
	}
	if e != nil {
		p.close()
		return nil, fail("management_tls_invalid")
	}
	m.id, m.provider = material.ID, p
	return m, nil
}

func managementTLSMaterial(raw []byte, host string) ([]byte, []byte, []*x509.Certificate, error) {
	bad := func() ([]byte, []byte, []*x509.Certificate, error) {
		return nil, nil, nil, fail("management_tls_invalid")
	}
	var input struct {
		CertificatePEM string `json:"certificatePEM"`
		PrivateKeyPEM  string `json:"privateKeyPEM"`
	}
	if _, e := wolExactObject(raw, []string{"certificatePEM", "privateKeyPEM"}, []string{"certificatePEM", "privateKeyPEM"}); e != nil {
		return bad()
	}
	if strictObject(raw, map[string]bool{"certificatePEM": true, "privateKeyPEM": true}, &input) != nil {
		return bad()
	}
	cert := []byte(input.CertificatePEM)
	chain, e := parsePublicCertificates(cert)
	if e != nil {
		return bad()
	}
	exact := false
	if ip := net.ParseIP(host); ip != nil {
		for _, san := range chain[0].IPAddresses {
			exact = exact || san.Equal(ip)
		}
	} else {
		for _, san := range chain[0].DNSNames {
			exact = exact || san == host
		}
	}
	if !exact || chain[0].VerifyHostname(host) != nil {
		return bad()
	}
	return cert, []byte(input.PrivateKeyPEM), chain, nil
}

// managementTLSChain pins the exact last supplied CA certificate, not just
// its subject name or public key. The startup file explicitly nominates that anchor; there is
// no system-root, AIA, or live network lookup.
func managementTLSChain(chain []*x509.Certificate, host string, now time.Time) ([32]byte, time.Time, error) {
	bad := func() ([32]byte, time.Time, error) {
		return [32]byte{}, time.Time{}, fail("management_tls_reload_chain")
	}
	if len(chain) < 2 || len(chain) > 8 || !chain[len(chain)-1].IsCA {
		return bad()
	}
	expiry := chain[0].NotAfter
	for i, certificate := range chain {
		if now.Before(certificate.NotBefore) || !now.Before(certificate.NotAfter) ||
			(i > 0 && chain[i-1].CheckSignatureFrom(certificate) != nil) {
			return bad()
		}
		if certificate.NotAfter.Before(expiry) {
			expiry = certificate.NotAfter
		}
	}
	anchor := chain[len(chain)-1]
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(anchor)
	for _, certificate := range chain[1 : len(chain)-1] {
		intermediates.AddCert(certificate)
	}
	if _, e := chain[0].Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: intermediates, CurrentTime: now}); e != nil {
		return bad()
	}
	return sha256.Sum256(anchor.Raw), expiry, nil
}

// Reload checks the same privileged source. Only a valid newer chain can
// replace the active reference; any failed check leaves it unchanged.
func (m *ManagementTLS) Reload() (bool, error) {
	return m.reload(nil)
}

// ActivateVerifiedRenewal publishes one accepted issuance result to the
// currently served native endpoint. Legacy preapproved plans stay separate.
func (m *ManagementTLS) ActivateVerifiedRenewal(previous string, proof acmeissuer.VerifiedRenewal) (bool, error) {
	return m.activateVerifiedRenewal(previous, proof, nil)
}

func (m *ManagementTLS) activateVerifiedRenewal(previous string, proof acmeissuer.VerifiedRenewal, allowed func() bool) (bool, error) {
	return m.publishVerifiedRenewal(previous, proof, allowed, nil)
}

// A separate read-only recovery authority never signs an order. Unlike a
// fresh issuance it may observe the successor already installed on disk.
func (m *ManagementTLS) activateSealedNativeRecovery(previous string, proof acmeissuer.VerifiedRenewal, current func() bool) (bool, error) {
	if current == nil {
		return false, fail("management_tls_rotation_authority")
	}
	return m.publishVerifiedRenewal(previous, proof, nil, current)
}

func (m *ManagementTLS) publishVerifiedRenewal(previous string, proof acmeissuer.VerifiedRenewal, allowed, recovery func() bool) (bool, error) {
	if m == nil || m.source == "" || m.approvedLeaf != nil {
		return false, fail("management_tls_rotation_unavailable")
	}
	result, ok := proof.ReplacementFor(previous)
	if !ok || !validWOLHex(previous, 64) || !validWOLHex(result.Fingerprint, 64) {
		return false, fail("tls_deploy_renewal_receipt")
	}
	digest, _ := hex.DecodeString(result.Fingerprint)
	old, _ := hex.DecodeString(previous)
	expected := [32]byte(digest)
	m.reloadMu.Lock()
	defer m.reloadMu.Unlock()
	m.mu.RLock()
	closed := m.closed
	m.mu.RUnlock()
	if closed {
		return false, fail("management_tls_rotation_unavailable")
	}
	if m.leaf != [32]byte(old) && m.leaf != expected {
		return false, fail("management_tls_rotation_predecessor")
	}
	if recovery != nil {
		if !recovery() {
			return false, fail("management_tls_rotation_authority")
		}
		// A second startup or another approved hook may already have
		// installed this result. Do not restage or accept a third leaf.
		raw, err := readLocalPrivateInput(m.source, 96<<10)
		if err != nil {
			return false, fail("management_tls_reload_unavailable")
		}
		same := sha256.Sum256(raw) == m.last
		clear(raw)
		if !same || m.leaf == expected {
			return m.reloadLockedApproved(&expected, recovery)
		}
		allowed = recovery
	}
	if allowed != nil {
		pin := m.last
		if m.leaf != [32]byte(old) || !allowed() {
			return false, fail("management_tls_rotation_authority")
		}
		err := stageRecoveredManagementCertificate(m.origin, m.source, previous, result, func(digest [32]byte) bool {
			return digest == pin && allowed()
		})
		if err != nil {
			return false, err
		}
	} else if _, err := stageVerifiedManagementRenewal(m.origin, m.source, previous, proof); err != nil {
		return false, err
	}
	return m.reloadLockedApproved(&expected, recovery)
}

func (m *ManagementTLS) reload(expected *[32]byte) (bool, error) {
	m.reloadMu.Lock()
	defer m.reloadMu.Unlock()
	return m.reloadLocked(expected)
}

func (m *ManagementTLS) reloadLocked(expected *[32]byte) (bool, error) {
	return m.reloadLockedApproved(expected, nil)
}

func (m *ManagementTLS) reloadLockedApproved(expected *[32]byte, recovery func() bool) (bool, error) {
	m.mu.RLock()
	closed := m.closed
	m.mu.RUnlock()
	if closed || m.source == "" {
		return false, fail("management_tls_reload_unavailable")
	}
	raw, e := readLocalPrivateInput(m.source, 96<<10)
	if e != nil {
		return false, fail("management_tls_reload_unavailable")
	}
	defer clear(raw)
	digest := sha256.Sum256(raw)
	if expected == nil && digest == m.last {
		return false, nil
	}
	cert, key, chain, e := managementTLSMaterial(raw, m.host)
	if e != nil {
		return false, e
	}
	defer clear(key)
	if expected != nil && sha256.Sum256(chain[0].Raw) != *expected {
		return false, fail("management_tls_rotation_leaf")
	}
	if recovery != nil && (expected == nil || (m.leaf == *expected && digest != m.last)) {
		return false, fail("management_tls_rotation_authority")
	}
	if digest == m.last {
		if recovery != nil {
			release := pinSealedManagementSource(m.source, digest, recovery)
			if release == nil {
				return false, fail("management_tls_rotation_authority")
			}
			defer release()
		}
		return false, nil
	}
	now := time.Now()
	if m.approvedLeaf != nil {
		if sha256.Sum256(chain[0].Raw) != *m.approvedLeaf {
			return false, fail("management_tls_rotation_leaf")
		}
		if now.Before(m.rotationNotBefore) {
			return false, fail("management_tls_rotation_not_due")
		}
	}
	anchor, expiry, e := managementTLSChain(chain, m.host, now)
	if e != nil || anchor != m.anchor || !expiry.After(m.expiry) {
		return false, fail("management_tls_reload_chain")
	}
	next := m.binding
	next.Revision++
	material, e := m.provider.stage(next, cert, key, now)
	if e != nil {
		return false, fail("management_tls_reload_material")
	}
	// Keep filesystem checks off the handshake lock. reloadMu serializes
	// both publication and Close throughout this operation.
	if recovery != nil {
		release := pinSealedManagementSource(m.source, digest, recovery)
		if release == nil {
			_ = m.provider.lock(material.ID)
			return false, fail("management_tls_rotation_authority")
		}
		defer release()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.provider.activate(material.ID, next, time.Now()) != nil {
		_ = m.provider.lock(material.ID)
		return false, fail("management_tls_reload_unavailable")
	}
	m.provider.retire(m.id, time.Now())
	m.id, m.binding, m.last, m.expiry = material.ID, next, digest, expiry
	m.leaf = sha256.Sum256(chain[0].Raw)
	return true, nil
}

func (m *ManagementTLS) Close() {
	if m != nil {
		m.reloadMu.Lock()
		defer m.reloadMu.Unlock()
		m.mu.Lock()
		defer m.mu.Unlock()
		m.closed = true
		m.provider.close()
	}
}

func (m *ManagementTLS) TLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"}, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		// IP clients normally omit SNI; their certificate verification remains mandatory.
		if h.ServerName != m.host && !(h.ServerName == "" && net.ParseIP(m.host) != nil) {
			return nil, fail("management_tls_sni_denied")
		}
		m.mu.RLock()
		defer m.mu.RUnlock()
		return m.provider.referenceCertificate(m.id, m.binding, time.Now())
	}}
}
