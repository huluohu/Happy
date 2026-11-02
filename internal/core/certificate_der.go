package core

import "encoding/pem"

const certificateDERMaxBytes = 16 << 10

// Armor only; the existing admitted x509 validator must accept this one exact DER
// object before any report or approval exists. No binary trimming or key decoding.
func publicDERPEM(data []byte) ([]byte, error) {
	if len(data) == 0 || len(data) > certificateDERMaxBytes {
		return nil, fail("certificate_limit")
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: data}), nil
}

func (g *Gateway) InspectDERPublicCertificate(p Principal, data []byte, hostname string) (CertificateReport, error) {
	return g.inspectPublicCertificate(p, data, hostname, true)
}

func (g *Gateway) PreviewDERPublicCertificate(p Principal, name string, data []byte, enabled bool) (Plan, error) {
	if e := g.authorizePrincipal(p, true); e != nil {
		return Plan{}, e
	}
	if !auditAccess(p, name) {
		return Plan{}, fail("forbidden")
	}
	material, e := publicDERPEM(data)
	if e != nil {
		return Plan{}, e
	}
	// Actual ASN.1 parsing and semantic validation stay within Preview's admission.
	return g.PreviewPublicCertificate(p, name, string(material), enabled)
}
