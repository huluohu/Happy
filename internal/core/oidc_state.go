package core

import (
	"bytes"
	"context"
	"encoding/json"
	"happy.local/happy/internal/oidcauth"
	"net/netip"
	"strings"
)

const oidcFeatureSchema = 21
const oidcProviderOperation = "identity.oidc.provider"
const oidcMappingOperation = "identity.oidc.mapping"

func oidcOperation(op string) bool { return op == oidcProviderOperation || op == oidcMappingOperation }

type OIDCProviderDraft struct {
	Config  oidcauth.Config         `json:"config"`
	Pins    map[string][]netip.Addr `json:"pins"`
	Enabled bool                    `json:"enabled"`
}
type OIDCProviderRecord struct {
	Config   oidcauth.Config         `json:"config"`
	Pins     map[string][]netip.Addr `json:"pins"`
	Enabled  bool                    `json:"enabled"`
	Revision uint64                  `json:"revision"`
}
type OIDCMappingDraft struct {
	ProviderID string `json:"providerId"`
	Subject    string `json:"subject"`
	AccountID  string `json:"accountId"`
	Revoke     bool   `json:"revoke"`
}
type OIDCMapping struct {
	ID         string `json:"id"`
	ProviderID string `json:"providerId"`
	Issuer     string `json:"issuer"`
	Subject    string `json:"subject"`
	AccountID  string `json:"accountId"`
	Enabled    bool   `json:"enabled"`
	Revision   uint64 `json:"revision"`
}
type OIDCConfiguration struct {
	Version   uint64               `json:"version"`
	Providers []OIDCProviderRecord `json:"providers"`
	Mappings  []OIDCMapping        `json:"mappings"`
}

// OIDCConfigurationState adds only process-local resolver installation status.
// It is not embedded into private persistence and proves no provider secret exists.
type OIDCConfigurationState struct {
	OIDCConfiguration
	CredentialResolverAvailable bool `json:"credentialResolverAvailable"`
}
type oidcDisk struct {
	Format int    `json:"format"`
	Epoch  string `json:"epoch"`
	OIDCConfiguration
}

type absentOIDCCredentials struct{}

func (absentOIDCCredentials) ResolveOIDCSecret(context.Context, string) ([]byte, error) {
	return nil, fail("oidc_credential_unavailable")
}
func cloneOIDCProvider(p OIDCProviderRecord) OIDCProviderRecord {
	p.Config.Algorithms = append([]string(nil), p.Config.Algorithms...)
	pins := map[string][]netip.Addr{}
	for endpoint, ips := range p.Pins {
		pins[endpoint] = append([]netip.Addr(nil), ips...)
	}
	p.Pins = pins
	return p
}
func oidcProviderValid(p OIDCProviderRecord) bool {
	if !namePattern.MatchString(p.Config.ProviderID) || p.Revision == 0 || p.Revision > configurationMaxVersion {
		return false
	}
	expected := map[string]bool{strings.TrimSuffix(p.Config.Issuer, "/") + "/.well-known/openid-configuration": true, p.Config.TokenEndpoint: true, p.Config.JWKSURI: true}
	if len(p.Pins) != len(expected) {
		return false
	}
	for endpoint := range p.Pins {
		if !expected[endpoint] {
			return false
		}
	}
	c, e := oidcauth.New(p.Config, oidcauth.NetworkPolicy{Endpoints: p.Pins}, absentOIDCCredentials{})
	if e != nil {
		return false
	}
	c.Close()
	return true
}
func oidcSubjectValid(subject string) bool {
	if subject == "" || len(subject) > 255 {
		return false
	}
	for _, r := range subject {
		if r < 33 || r > 126 {
			return false
		}
	}
	return true
}
func validateOIDCState(s diskState) error {
	d := s.OIDC
	if d == nil {
		if s.Schema == oidcFeatureSchema {
			return fail("oidc_state_invalid")
		}
		for _, j := range s.Jobs {
			if oidcOperation(j.Operation) {
				return fail("oidc_state_invalid")
			}
		}
		return nil
	}
	if s.Schema < oidcFeatureSchema || s.Identity == nil || d.Format != 1 || d.Epoch != s.Identity.Epoch() || d.Version == 0 || d.Version > configurationMaxVersion || len(d.Providers) > 16 || len(d.Mappings) > 256 {
		return fail("oidc_state_invalid")
	}
	providers := map[string]OIDCProviderRecord{}
	for _, p := range d.Providers {
		if _, exists := providers[p.Config.ProviderID]; exists || !oidcProviderValid(p) || p.Revision > d.Version {
			return fail("oidc_state_invalid")
		}
		providers[p.Config.ProviderID] = p
	}
	ids, subjects := map[string]bool{}, map[string]bool{}
	for _, m := range d.Mappings {
		p, exists := providers[m.ProviderID]
		key := m.ProviderID + "\x00" + m.Subject
		if !exists || m.Issuer != p.Config.Issuer || !oidcSubjectValid(m.Subject) || !validWOLHex(m.ID, 48) || !validWOLHex(m.AccountID, 64) || ids[m.ID] || subjects[key] || m.Revision == 0 || m.Revision > d.Version {
			return fail("oidc_state_invalid")
		}
		found := false
		for _, a := range s.Identity.Accounts() {
			if a.ID == m.AccountID {
				found = true
				break
			}
		}
		if !found {
			return fail("oidc_state_invalid")
		}
		ids[m.ID] = true
		subjects[key] = true
	}
	return nil
}

// Private canonical encoding rejects duplicate, unknown and case-aliased fields.
// It is deliberately not a manually editable public configuration format.
func decodeOIDCDisk(raw []byte) (*oidcDisk, error) {
	var d oidcDisk
	if json.Unmarshal(raw, &d) != nil {
		return nil, fail("oidc_state_invalid")
	}
	canonical, e := json.Marshal(d)
	if e != nil || !bytes.Equal(raw, canonical) {
		return nil, fail("oidc_state_invalid")
	}
	return &d, nil
}
func (g *Gateway) oidcOwnerLocked(p Principal) error {
	if e := g.authorizeLocked(p, true); e != nil {
		return e
	}
	if p.Scoped {
		return fail("forbidden")
	}
	if g.state.Identity == nil {
		return fail("identity_uninitialized")
	}
	return nil
}
func (g *Gateway) oidcVersionLocked() uint64 {
	if g.state.OIDC == nil {
		return 0
	}
	return g.state.OIDC.Version
}
func (g *Gateway) ReadOIDCConfiguration(p Principal) (OIDCConfigurationState, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.oidcOwnerLocked(p); e != nil {
		return OIDCConfigurationState{}, e
	}
	out := OIDCConfigurationState{OIDCConfiguration: OIDCConfiguration{Providers: []OIDCProviderRecord{}, Mappings: []OIDCMapping{}}, CredentialResolverAvailable: g.oidcCredentials != nil}
	if d := g.state.OIDC; d != nil {
		out.Version = d.Version
		for _, p := range d.Providers {
			out.Providers = append(out.Providers, cloneOIDCProvider(p))
		}
		out.Mappings = append(out.Mappings, d.Mappings...)
	}
	return out, nil
}
func (g *Gateway) oidcProviderLocked(id string) (OIDCProviderRecord, bool) {
	if d := g.state.OIDC; d != nil {
		for _, p := range d.Providers {
			if p.Config.ProviderID == id {
				return p, true
			}
		}
	}
	return OIDCProviderRecord{}, false
}
