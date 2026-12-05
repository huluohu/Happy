package core

import (
	"bytes"
	"crypto/x509"
	"time"
)

// This is a local fallback suggestion, not CA renewal information or proof of
// issuance, trust, deployability or ongoing authorization. Only the leaf's
// lifetime is used. Time comparisons use the same inclusive end as inspection.
func observedCertificateRenewalWindow(leaf *x509.Certificate, now time.Time) *CertificateRenewalWindow {
	if leaf.IsCA || bytes.Equal(leaf.RawIssuer, leaf.RawSubject) ||
		len(leaf.DNSNames)+len(leaf.IPAddresses) == 0 || now.Before(leaf.NotBefore) {
		return nil
	}
	serverUse := len(leaf.ExtKeyUsage)+len(leaf.UnknownExtKeyUsage) == 0
	for _, eku := range leaf.ExtKeyUsage {
		if eku == x509.ExtKeyUsageServerAuth || eku == x509.ExtKeyUsageAny {
			serverUse = true
			break
		}
	}
	// X.509 validity has seconds precision; using Unix seconds avoids the
	// time.Duration saturation case with long-lived imported certificates.
	issued, expires := leaf.NotBefore.Unix(), leaf.NotAfter.Unix()
	if !serverUse || expires <= issued {
		return nil
	}
	lifetime := expires - issued
	// ceil(2*lifetime/3), so the reminder never opens early due to rounding.
	start := time.Unix(expires-lifetime/3, 0).UTC()
	status := "upcoming"
	if now.After(leaf.NotAfter) {
		status = "expired"
	} else if !now.Before(start) {
		status = "due"
	}
	return &CertificateRenewalWindow{StartsAt: start, Status: status}
}
