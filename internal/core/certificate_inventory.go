package core

import (
	"reflect"
	"time"
)

func isPassive(s Spec) bool {
	return s.Kind == "wol" || s.Kind == "ipdb" || s.Kind == "certificate" || s.Kind == "ddns" || s.Kind == "stun"
}

func validateCertificateSpec(s Spec) error {
	if !namePattern.MatchString(s.Name) || s.CertificatePEM == "" {
		return fail("certificate_invalid")
	}
	expected := Spec{Kind: "certificate", Name: s.Name, CertificatePEM: s.CertificatePEM, CertificateSHA256: certificateHash([]byte(s.CertificatePEM)), Enabled: s.Enabled}
	if !reflect.DeepEqual(s, expected) {
		return fail("certificate_invalid")
	}
	_, e := inspectPublicCertificates([]byte(s.CertificatePEM), "", time.Time{})
	return e
}
func (g *Gateway) PreviewPublicCertificate(p Principal, name, material string, enabled bool) (Plan, error) {
	return g.Preview(p, Spec{Kind: "certificate", Name: name, CertificatePEM: material, CertificateSHA256: certificateHash([]byte(material)), Enabled: enabled})
}

type CertificateInventoryReport struct {
	Name    string            `json:"name"`
	Version uint64            `json:"version"`
	Enabled bool              `json:"enabled"`
	Report  CertificateReport `json:"report"`
}

func (g *Gateway) ReadPublicCertificate(p Principal, name, hostname string) (CertificateInventoryReport, error) {
	selected, version, e := g.snapshotPublicCertificate(p, name)
	if e != nil {
		return CertificateInventoryReport{}, e
	}
	report, e := g.InspectPublicCertificate(p, []byte(selected.CertificatePEM), hostname)
	if e != nil {
		return CertificateInventoryReport{}, e
	}
	return CertificateInventoryReport{Name: name, Version: version, Enabled: selected.Enabled, Report: report}, nil
}

func (g *Gateway) snapshotPublicCertificate(p Principal, name string) (Spec, uint64, error) {
	if e := g.authorizePrincipal(p, false); e != nil {
		return Spec{}, 0, e
	}
	if !auditAccess(p, name) {
		return Spec{}, 0, fail("forbidden")
	}
	g.mu.Lock()
	if e := g.authorizeLocked(p, false); e != nil {
		g.mu.Unlock()
		return Spec{}, 0, e
	}
	if g.closed {
		g.mu.Unlock()
		return Spec{}, 0, fail("closed")
	}
	if g.state.WriteBlocked {
		g.mu.Unlock()
		return Spec{}, 0, fail("recovery_required")
	}
	var selected Spec
	found := false
	version := g.state.Version
	for _, s := range g.state.Services {
		if s.Name == name && s.Kind == "certificate" {
			selected = s
			found = true
			break
		}
	}
	g.mu.Unlock()
	if !found {
		return Spec{}, 0, fail("certificate_unavailable")
	}
	return selected, version, nil
}
func (g *Gateway) PreviewCertificateRestore(p Principal, name string, version uint64) (Plan, error) {
	return g.previewHistorical(p, name, version, "certificate", "certificate.restore")
}
