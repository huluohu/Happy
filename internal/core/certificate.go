package core

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const certificateMaxBytes = 64 << 10

type CertificateInfo struct {
	SHA256             string    `json:"sha256"`
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	Serial             string    `json:"serial"`
	DNSNames           []string  `json:"dnsNames"`
	IPAddresses        []string  `json:"ipAddresses"`
	SignatureAlgorithm string    `json:"signatureAlgorithm"`
	PublicKeyAlgorithm string    `json:"publicKeyAlgorithm"`
	IsCA               bool      `json:"isCA"`
	NotBefore          time.Time `json:"notBefore"`
	NotAfter           time.Time `json:"notAfter"`
	TimeStatus         string    `json:"timeStatus"`
}

type CertificateRenewalWindow struct {
	StartsAt time.Time `json:"startsAt"`
	Status   string    `json:"status"`
}

// These are observations, not a TLS deployment or a trust decision. In particular,
// a root supplied by the caller is never installed or treated as a trusted root.
type CertificateReport struct {
	InputFormat    string                    `json:"inputFormat,omitempty"`
	InputSHA256    string                    `json:"inputSHA256,omitempty"`
	SHA256         string                    `json:"sha256"`
	ObservedAt     time.Time                 `json:"observedAt"`
	Certificates   []CertificateInfo         `json:"certificates"`
	HostnameStatus string                    `json:"hostnameStatus"`
	ChainStatus    string                    `json:"chainStatus"`
	CurrentlyValid bool                      `json:"currentlyValid"`
	Trust          string                    `json:"trust"`
	Revocation     string                    `json:"revocation"`
	KeyPossession  string                    `json:"keyPossession"`
	Deployment     string                    `json:"deployment"`
	RenewalWindow  *CertificateRenewalWindow `json:"renewalWindow,omitempty"`
}

func certificateHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func parsePublicCertificates(data []byte) ([]*x509.Certificate, error) {
	if len(data) == 0 || len(data) > certificateMaxBytes {
		return nil, fail("certificate_limit")
	}
	remaining := bytes.Trim(data, " \t\r\n")
	certificates := []*x509.Certificate{}
	seen := map[string]bool{}
	const begin = "-----BEGIN CERTIFICATE-----"
	const end = "-----END CERTIFICATE-----"
	for len(remaining) > 0 {
		if len(certificates) >= 8 {
			return nil, fail("certificate_limit")
		}
		if !bytes.HasPrefix(remaining, []byte(begin)) {
			return nil, fail("certificate_invalid")
		}
		at := bytes.Index(remaining, []byte(end))
		if at < 0 {
			return nil, fail("certificate_invalid")
		}
		if bytes.Contains(remaining[len(begin):at], []byte("-----BEGIN")) {
			return nil, fail("certificate_invalid")
		}
		// Decode one exact first block. pem.Decode on the whole input can skip a
		// malformed leading block and accept a later valid block instead.
		block, rest := pem.Decode(remaining[:at+len(end)])
		if block == nil || len(rest) != 0 || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, fail("certificate_invalid")
		}
		if len(block.Bytes) > 16<<10 {
			return nil, fail("certificate_limit")
		}
		fingerprint := certificateHash(block.Bytes)
		if seen[fingerprint] {
			return nil, fail("certificate_invalid")
		}
		seen[fingerprint] = true
		c, e := x509.ParseCertificate(block.Bytes)
		if e != nil {
			return nil, fail("certificate_invalid")
		}
		certificates = append(certificates, c)
		remaining = bytes.Trim(remaining[at+len(end):], " \t\r\n")
	}
	if len(certificates) == 0 {
		return nil, fail("certificate_invalid")
	}
	for i := 0; i+1 < len(certificates); i++ {
		child, parent := certificates[i], certificates[i+1]
		if !bytes.Equal(child.RawIssuer, parent.RawSubject) || child.CheckSignatureFrom(parent) != nil {
			return nil, fail("certificate_chain")
		}
	}
	return certificates, nil
}

func certificateHostname(host string) bool {
	if host == "" {
		return true
	}
	if len(host) > 253 {
		return false
	}
	if ip, e := netip.ParseAddr(host); e == nil {
		return ip.Zone() == ""
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range []byte(label) {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func certificateText(s string, limit int) bool {
	if len(s) > limit || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func inspectPublicCertificates(data []byte, hostname string, now time.Time) (CertificateReport, error) {
	if !certificateHostname(hostname) {
		return CertificateReport{}, fail("certificate_hostname")
	}
	certificates, e := parsePublicCertificates(data)
	if e != nil {
		return CertificateReport{}, e
	}
	r := CertificateReport{SHA256: certificateHash(data), ObservedAt: now.UTC(), Certificates: []CertificateInfo{}, HostnameStatus: "not_checked", ChainStatus: "incomplete", CurrentlyValid: true, Trust: "not_checked", Revocation: "not_checked", KeyPossession: "not_checked", Deployment: "not_configured"}
	for _, c := range certificates {
		subject, issuer := c.Subject.String(), c.Issuer.String()
		if !certificateText(subject, 4096) || !certificateText(issuer, 4096) || len(c.DNSNames) > 128 || len(c.IPAddresses) > 128 {
			return CertificateReport{}, fail("certificate_limit")
		}
		info := CertificateInfo{SHA256: certificateHash(c.Raw), Subject: subject, Issuer: issuer, Serial: c.SerialNumber.String(), DNSNames: append([]string{}, c.DNSNames...), IPAddresses: []string{}, SignatureAlgorithm: c.SignatureAlgorithm.String(), PublicKeyAlgorithm: c.PublicKeyAlgorithm.String(), IsCA: c.IsCA, NotBefore: c.NotBefore, NotAfter: c.NotAfter, TimeStatus: "valid"}
		for _, name := range c.DNSNames {
			if !certificateText(name, 253) {
				return CertificateReport{}, fail("certificate_invalid")
			}
		}
		for _, ip := range c.IPAddresses {
			info.IPAddresses = append(info.IPAddresses, ip.String())
		}
		if now.Before(c.NotBefore) {
			info.TimeStatus = "not_yet_valid"
		} else if now.After(c.NotAfter) {
			info.TimeStatus = "expired"
		}
		if info.TimeStatus != "valid" {
			r.CurrentlyValid = false
		}
		r.Certificates = append(r.Certificates, info)
	}
	r.RenewalWindow = observedCertificateRenewalWindow(certificates[0], now)
	last := certificates[len(certificates)-1]
	if bytes.Equal(last.RawIssuer, last.RawSubject) {
		if last.CheckSignature(last.SignatureAlgorithm, last.RawTBSCertificate, last.Signature) != nil {
			return CertificateReport{}, fail("certificate_chain")
		}
		r.ChainStatus = "linked"
		if len(certificates) == 1 {
			r.ChainStatus = "self_signed"
		}
	}
	if hostname != "" {
		r.HostnameStatus = "matched"
		if certificates[0].VerifyHostname(hostname) != nil {
			r.HostnameStatus = "mismatch"
		}
	}
	return r, nil
}

// Content belongs to this authenticated caller; this read creates no stored object,
// approval, audit entry, plan, private-key material, DNS query or network operation.
func (g *Gateway) InspectPublicCertificate(p Principal, data []byte, hostname string) (CertificateReport, error) {
	return g.inspectPublicCertificate(p, data, hostname, false)
}

func (g *Gateway) inspectPublicCertificate(p Principal, data []byte, hostname string, der bool) (CertificateReport, error) {
	if e := authorize(p, false); e != nil {
		return CertificateReport{}, e
	}
	select {
	case g.certificateBudget <- struct{}{}:
		defer func() { <-g.certificateBudget }()
	default:
		return CertificateReport{}, fail("certificate_busy")
	}
	g.mu.Lock()
	if e := g.authorizeLocked(p, false); e != nil {
		g.mu.Unlock()
		return CertificateReport{}, e
	}
	if g.closed {
		g.mu.Unlock()
		return CertificateReport{}, fail("closed")
	}
	if g.state.WriteBlocked {
		g.mu.Unlock()
		return CertificateReport{}, fail("recovery_required")
	}
	now := g.now()
	g.mu.Unlock()
	inputSHA := ""
	if der {
		original := data
		var e error
		data, e = publicDERPEM(data)
		if e != nil {
			return CertificateReport{}, e
		}
		inputSHA = certificateHash(original)
	}
	r, e := inspectPublicCertificates(data, hostname, now)
	if e != nil {
		return CertificateReport{}, e
	}
	if der {
		r.InputFormat = "der"
		r.InputSHA256 = inputSHA
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, false); e != nil {
		return CertificateReport{}, e
	}
	if g.closed {
		return CertificateReport{}, fail("closed")
	}
	if g.state.WriteBlocked {
		return CertificateReport{}, fail("recovery_required")
	}
	return r, nil
}
