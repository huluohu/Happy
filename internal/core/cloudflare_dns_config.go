package core

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/ddnscloudflare"
	"net/netip"
	"reflect"
)

const cloudflareDNSSchema = 35

// CloudflareDNSConfig is non-secret passive configuration; saving it never authorizes provider traffic.
type CloudflareDNSConfig struct {
	Provider      string `json:"provider"`
	CredentialRef string `json:"credentialRef"`
	ZoneID        string `json:"zoneId"`
	RecordID      string `json:"recordId"`
	RecordName    string `json:"recordName"`
	RecordType    string `json:"recordType"`
	Content       string `json:"content"`
}

func canonicalCloudflareDNS(c CloudflareDNSConfig) (CloudflareDNSConfig, error) {
	r := ddnscloudflare.Record{ZoneID: c.ZoneID, RecordID: c.RecordID, Name: c.RecordName, Type: c.RecordType}
	if c.Provider != "cloudflare-v1" || !validCloudflareDNSCredentialRef(c.CredentialRef) || ddnscloudflare.ValidateContent(r, c.Content) != nil {
		return CloudflareDNSConfig{}, fail("cloudflare_dns_invalid")
	}
	ip, e := netip.ParseAddr(c.Content)
	if e != nil || ip.IsUnspecified() || ip.IsMulticast() {
		return CloudflareDNSConfig{}, fail("cloudflare_dns_invalid")
	}
	return c, nil
}
func (c *CloudflareDNSConfig) UnmarshalJSON(raw []byte) error {
	keys := []string{"provider", "credentialRef", "zoneId", "recordId", "recordName", "recordType", "content"}
	fields, e := wolExactObject(raw, keys, keys)
	if e != nil {
		return fail("cloudflare_dns_invalid")
	}
	for _, v := range fields {
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return fail("cloudflare_dns_invalid")
		}
	}
	type plain CloudflareDNSConfig
	var p plain
	if json.Unmarshal(raw, &p) != nil {
		return fail("cloudflare_dns_invalid")
	}
	out, e := canonicalCloudflareDNS(CloudflareDNSConfig(p))
	if e != nil {
		return e
	}
	*c = out
	return nil
}
func validateCloudflareDNSSpec(s Spec) error {
	if s.CloudflareDNS == nil || s.Kind != "ddns" || !namePattern.MatchString(s.Name) {
		return fail("cloudflare_dns_invalid")
	}
	c, e := canonicalCloudflareDNS(*s.CloudflareDNS)
	if e != nil {
		return e
	}
	expected := Spec{Kind: "ddns", Name: s.Name, Enabled: s.Enabled, CloudflareDNS: &c}
	if !reflect.DeepEqual(s, expected) {
		return fail("cloudflare_dns_invalid")
	}
	return nil
}
func (s *Spec) validateCloudflareDNSJSON(fields map[string]json.RawMessage) error {
	if v, ok := fields["cloudflareDNS"]; ok {
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) || s.CloudflareDNS == nil {
			return fail("cloudflare_dns_invalid")
		}
		return validateCloudflareDNSSpec(*s)
	}
	return nil
}
func cloudflareDNSTarget(c *CloudflareDNSConfig) string {
	if c == nil {
		return ""
	}
	return c.ZoneID + ":" + c.RecordID
}
func validateCloudflareDNSConfigurations(services []Spec) error {
	seen := map[string]bool{}
	for _, s := range services {
		if s.CloudflareDNS == nil {
			continue
		}
		if e := validateCloudflareDNSSpec(s); e != nil {
			return e
		}
		key := cloudflareDNSTarget(s.CloudflareDNS)
		if seen[key] {
			return fail("cloudflare_dns_target_conflict")
		}
		seen[key] = true
	}
	return nil
}
func stateHasCloudflareDNS(s diskState) bool {
	for _, j := range s.Jobs {
		if j.CloudflareDNS != nil || j.Operation == cloudflareDNSUpdateOperation {
			return true
		}
	}
	for _, a := range s.Audit {
		if a.CloudflareDNS != nil || a.Action == cloudflareDNSUpdateOperation {
			return true
		}
	}
	for _, services := range stateFeatureServices(s) {
		for _, v := range services {
			if v.CloudflareDNS != nil {
				return true
			}
		}
	}
	return false
}
func validateCloudflareDNSFeatureState(s diskState) error {
	if e := validateCloudflareDNSEvidenceState(s); e != nil {
		return e
	}
	if stateHasCloudflareDNS(s) && s.Schema < cloudflareDNSSchema {
		return fail("feature_schema_invalid")
	}
	for _, services := range stateFeatureServices(s) {
		if e := validateCloudflareDNSConfigurations(services); e != nil {
			return e
		}
	}
	return nil
}
func (g *Gateway) cloudflareDNSOwnerLocked(p Principal) error {
	if g.state.Identity == nil || p.Role != "owner" || p.Scoped || p.authority == nil {
		return fail("forbidden")
	}
	if e := g.authorizeLocked(p, false); e != nil {
		return e
	}
	if !g.activeIssuedAuthorityLocked(p.authority) {
		return fail("unauthorized")
	}
	return nil
}
func (g *Gateway) cloudflareDNSConfigurationOwnerLocked(p Principal, s Spec) error {
	required := s.CloudflareDNS != nil
	for _, old := range g.state.Services {
		if old.Name == s.Name && old.CloudflareDNS != nil {
			required = true
		}
	}
	if !required {
		return nil
	}
	if e := g.cloudflareDNSOwnerLocked(p); e != nil {
		return e
	}
	return validateCloudflareDNSConfigurations(configServices(g.state.Services, s))
}
func (g *Gateway) cloudflareDNSHistoricalOwnerLocked(p Principal, j Job) error {
	for _, services := range stateFeatureServices(g.state) {
		for _, s := range services {
			if s.Name == j.Service && s.CloudflareDNS != nil {
				return g.cloudflareDNSOwnerLocked(p)
			}
		}
	}
	return nil
}
