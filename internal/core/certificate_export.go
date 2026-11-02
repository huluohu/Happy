package core

import (
	"encoding/hex"
	"strconv"
)

type CertificateExport struct {
	Filename    string
	ContentType string
	Content     string
	SHA256      string
	Version     uint64
}

// The supplied token describes an authorized current inventory snapshot. This
// read neither authorizes a configuration change nor asserts trust/validity.
func (g *Gateway) ExportPublicCertificate(p Principal, name string, version uint64, fingerprint string) (CertificateExport, error) {
	s, current, e := g.snapshotPublicCertificate(p, name)
	if e != nil {
		return CertificateExport{}, e
	}
	decoded, e := hex.DecodeString(fingerprint)
	if e != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != fingerprint {
		return CertificateExport{}, fail("certificate_invalid")
	}
	if version != current || fingerprint != s.CertificateSHA256 {
		return CertificateExport{}, fail("config_conflict")
	}
	report, e := g.InspectPublicCertificate(p, []byte(s.CertificatePEM), "")
	if e != nil {
		return CertificateExport{}, e
	}
	if report.SHA256 != fingerprint {
		return CertificateExport{}, fail("certificate_invalid")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, false); e != nil {
		return CertificateExport{}, e
	}
	if g.closed {
		return CertificateExport{}, fail("closed")
	}
	if g.state.WriteBlocked {
		return CertificateExport{}, fail("recovery_required")
	}
	if g.state.Version != version {
		return CertificateExport{}, fail("config_conflict")
	}
	return CertificateExport{Filename: "happy-public-" + name + "-v" + strconv.FormatUint(version, 10) + "-" + fingerprint[:12] + ".pem", ContentType: "application/x-pem-file", Content: s.CertificatePEM, SHA256: fingerprint, Version: version}, nil
}
