package core

import (
	"crypto/tls"
	"encoding/hex"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const frontendTLSOperation = "http.frontend_tls"

type frontendTLSPolicy struct {
	FileAuto          *frontendFileAutoGrant `json:"fileAuto,omitempty"`
	FileSource        string                 `json:"fileSource,omitempty"`
	ManualCustody     string                 `json:"manualCustody,omitempty"`
	RedirectHosts     []string               `json:"redirectHosts,omitempty"`
	HTTPHosts         []string               `json:"httpHosts,omitempty"`
	Listen            string                 `json:"listen"`
	Certificate       string                 `json:"certificate"`
	CertificateSHA256 string                 `json:"certificateSHA256"`
	LeafSHA256        string                 `json:"leafSHA256"`
	SPKI              string                 `json:"spki"`
	MaterialID        string                 `json:"materialId"`
	MaterialOwner     string                 `json:"materialOwner"`
	MaterialRevision  uint64                 `json:"materialRevision"`
	Revision          uint64                 `json:"revision"`
	Hosts             []string               `json:"hosts"`
	Enabled           bool                   `json:"enabled"`
	Locked            bool                   `json:"locked"`
	Pending           bool                   `json:"pending"`
	JobID             string                 `json:"jobId"`
}

func (r frontendTLSPolicy) materialBinding() frontendTLSMaterialBinding {
	return frontendTLSMaterialBinding{Owner: r.MaterialOwner, Certificate: r.Certificate, Revision: r.MaterialRevision}
}

type frontendTLSStage struct {
	public                   frontendTLSMaterial
	binding                  frontendTLSMaterialBinding
	principal                Principal
	version, identityVersion uint64
	certificateSHA256        string
}
type FrontendTLSCertificateDraft struct {
	Certificate string   `json:"certificate"`
	MaterialID  string   `json:"materialId"`
	Hosts       []string `json:"hosts"`
}
type FrontendTLSCertificateReview struct {
	Certificate string   `json:"certificate"`
	Fingerprint string   `json:"fingerprint"`
	Hosts       []string `json:"hosts"`
}
type FrontendTLSDraft struct {
	RedirectHosts []string                      `json:"redirectHosts"`
	HTTPHosts     []string                      `json:"httpHosts"`
	Certificates  []FrontendTLSCertificateDraft `json:"certificates,omitempty"`
	Listen        string                        `json:"listen"`
	Certificate   string                        `json:"certificate"`
	MaterialID    string                        `json:"materialId"`
	Enabled       bool                          `json:"enabled"`
	Lock          bool                          `json:"lock"`
	Version       uint64                        `json:"version"`
}
type FrontendTLSReview struct {
	RedirectHosts         []string                       `json:"redirectHosts"`
	PreviousRedirectHosts []string                       `json:"previousRedirectHosts"`
	Routes                []FrontendTLSRouteReview       `json:"routes"`
	HTTPHosts             []string                       `json:"httpHosts"`
	PreviousHTTPHosts     []string                       `json:"previousHTTPHosts"`
	Certificates          []FrontendTLSCertificateReview `json:"certificates"`
	PreviousCertificates  []FrontendTLSCertificateReview `json:"previousCertificates"`
	PreviousCertificate   string                         `json:"previousCertificate"`
	PreviousFingerprint   string                         `json:"previousFingerprint"`
	PreviousMode          string                         `json:"previousMode"`
	Listen                string                         `json:"listen"`
	Certificate           string                         `json:"certificate"`
	Fingerprint           string                         `json:"fingerprint"`
	Hosts                 []string                       `json:"hosts"`
	Services              []string                       `json:"services"`
	Enabled               bool                           `json:"enabled"`
	Lock                  bool                           `json:"lock"`
	MaterialLifetime      string                         `json:"materialLifetime"`
}
type FrontendTLSPlan struct {
	Plan
	TLS FrontendTLSReview `json:"tls"`
}
type frontendTLSApproval struct {
	policies    []frontendTLSPolicy
	explicitSet bool
	policy      frontendTLSPolicy
	review      FrontendTLSReview
	lock        bool
}
type FrontendTLSFileSlot struct {
	AutomaticPaused bool     `json:"automaticPaused,omitempty"`
	Host            string   `json:"host"`
	Hosts           []string `json:"hosts"`
	FileSource      string   `json:"fileSource,omitempty"`
	Automatic       bool     `json:"automatic,omitempty"`
}

type FrontendTLSView struct {
	FileAutomaticPaused bool                           `json:"fileAutomaticPaused,omitempty"`
	FileSlots           []FrontendTLSFileSlot          `json:"fileSlots,omitempty"`
	FileAutomatic       bool                           `json:"fileAutomatic,omitempty"`
	FileSource          string                         `json:"fileSource,omitempty"`
	ManualEligible      bool                           `json:"manualEligible,omitempty"`
	ManualRetained      bool                           `json:"manualRetained,omitempty"`
	RedirectHosts       []string                       `json:"redirectHosts"`
	HTTPHosts           []string                       `json:"httpHosts"`
	Certificates        []FrontendTLSCertificateReview `json:"certificates"`
	MaterialAvailable   bool                           `json:"materialAvailable"`
	Enabled             bool                           `json:"enabled"`
	Listen              string                         `json:"listen"`
	Certificate         string                         `json:"certificate"`
	Fingerprint         string                         `json:"fingerprint"`
	Status              string                         `json:"status"`
	Revision            uint64                         `json:"revision"`
	Hosts               []string                       `json:"hosts"`
}
type FrontendTLSState struct {
	PairRenewal        *FrontendPairRenewalStatus `json:"pairRenewal,omitempty"`
	CanManage          bool                       `json:"canManage"`
	PrivateKeyMaxBytes int                        `json:"privateKeyMaxBytes"`
	Version            uint64                     `json:"version"`
	Mode               string                     `json:"mode"`
	Items              []FrontendTLSView          `json:"items"`
}

func validFrontendTLSPolicies(s diskState) bool {
	if validateStateFeatureSchema(s) != nil {
		return false
	}
	if s.Schema < 12 && stateHasBackendPool(s) {
		return false
	}
	if s.Schema < 11 && stateHasIPv6Backend(s) {
		return false
	}
	if s.Schema < 10 && stateHasBackendCNAME(s) {
		return false
	}
	if s.Schema < 9 && stateHasBackendDNS(s) {
		return false
	}
	if s.Schema < 8 && stateHasWildcards(s) {
		return false
	}
	if !tlsStateSchema(s.Schema) {
		return len(s.TLSListeners) == 0 && !protectedFrontendServices(s.Services)
	}
	if s.Identity == nil || len(s.TLSListeners) > 64 || s.Version > 9007199254740991 {
		return false
	}
	seen := map[string]frontendTLSPolicy{}
	hostsByListen := map[string]map[string]bool{}
	certsByListen := map[string]map[string]bool{}
	counts := map[string]int{}
	sources := map[string]map[string]bool{}
	custody := map[string]bool{}
	for _, r := range s.TLSListeners {
		counts[r.Listen]++
	}
	for _, r := range s.TLSListeners {
		if a := r.FileAuto; a != nil && (r.FileSource == "" || a.Pin.Inode == 0 || a.AuthVersion == 0 || a.IdentityVersion == 0 ||
			a.Owner == "" || len(a.Owner) > 128 || a.Owner != r.MaterialOwner || !frontendHex(a.Epoch, 32) ||
			!frontendHex(a.Anchor, 32) || !frontendHex(a.Frame, 32)) {
			return false
		}
		if r.FileSource != "" && (!frontendFileSourceName.MatchString(r.FileSource) || r.Certificate != frontendFileCertNameFor(r, counts[r.Listen] > 1) || r.ManualCustody == "") {
			return false
		}
		if r.FileSource != "" {
			if sources[r.Listen] == nil {
				sources[r.Listen] = map[string]bool{}
			}
			if sources[r.Listen][r.FileSource] {
				return false
			}
			sources[r.Listen][r.FileSource] = true
		}
		if r.ManualCustody != "" && (custody[r.ManualCustody] || counts[r.Listen] > 1 && r.FileSource == "") {
			return false
		}
		if r.ManualCustody != "" {
			custody[r.ManualCustody] = true
		}
		if r.ManualCustody != "" && (!frontendHex(r.ManualCustody, 24) || !r.Enabled || r.Locked || r.Pending || len(r.HTTPHosts)+len(r.RedirectHosts) > 0) {
			return false
		}
		a, e := netip.ParseAddrPort(r.Listen)
		if e != nil || a.String() != r.Listen || a.Addr().IsUnspecified() || (!a.Addr().IsLoopback() && !a.Addr().IsPrivate()) || a.Port() < 1024 || !namePattern.MatchString(r.Certificate) || !frontendHex(r.CertificateSHA256, 32) || !frontendHex(r.LeafSHA256, 32) || !frontendHex(r.SPKI, 32) || !frontendHex(r.MaterialID, 24) || r.MaterialOwner == "" || len(r.MaterialOwner) > 128 || r.MaterialRevision == 0 || r.Revision == 0 || r.Enabled && r.Locked || r.Revision > s.Version+1 || !r.Pending && r.Revision > s.Version || len(r.Hosts) < 1 || len(r.Hosts) > 128 || !frontendHex(r.JobID, 24) {
			return false
		}
		if previous, exists := seen[r.Listen]; exists {
			if s.Schema < 5 || !slices.Equal(previous.HTTPHosts, r.HTTPHosts) || !slices.Equal(previous.RedirectHosts, r.RedirectHosts) || previous.Revision != r.Revision || previous.JobID != r.JobID || previous.Enabled != r.Enabled || previous.Locked != r.Locked || previous.Pending != r.Pending || len(certsByListen[r.Listen]) >= 16 {
				return false
			}
		} else {
			hostsByListen[r.Listen] = map[string]bool{}
			certsByListen[r.Listen] = map[string]bool{}
		}
		if certsByListen[r.Listen][r.Certificate] {
			return false
		}
		certsByListen[r.Listen][r.Certificate] = true
		seen[r.Listen] = r
		hosts := hostsByListen[r.Listen]
		for _, h := range r.Hosts {
			valid := canonicalManagementHost(h) && strings.ToLower(h) == h
			if isWildcardDomain(h) {
				canonical, e := canonicalBusinessPattern(h)
				valid = s.Schema >= 8 && e == nil && canonical == h
			}
			if !valid || hosts[h] {
				return false
			}
			hosts[h] = true
		}
		if len(hosts) > 128 {
			return false
		}
	}
	for listen, r := range seen {
		if len(r.HTTPHosts) > 0 && s.Schema < 6 || len(r.RedirectHosts) > 0 && s.Schema < 7 || len(r.HTTPHosts)+len(r.RedirectHosts) > 128 {
			return false
		}
		seenHTTP := map[string]bool{}
		for _, host := range append(append([]string{}, r.HTTPHosts...), r.RedirectHosts...) {
			if !hostsByListen[listen][host] || seenHTTP[host] {
				return false
			}
			seenHTTP[host] = true
		}
	}
	for _, spec := range s.Services {
		if spec.HTTPPlaintext != nil && (s.Schema < 7 || spec.FrontendProtocol != "https") {
			return false
		}
	}
	return true
}
func (g *Gateway) frontendTLSOwnerLocked(p Principal) error {
	if e := g.authorizeLocked(p, true); e != nil {
		return e
	}
	if !auditFullAccess(p) {
		return fail("forbidden")
	}
	if g.state.Identity == nil {
		return fail("identity_uninitialized")
	}
	if g.state.WriteBlocked {
		return fail("recovery_required")
	}
	return nil
}
func (g *Gateway) frontendPolicyLocked(listen string) (frontendTLSPolicy, bool) {
	for _, r := range g.state.TLSListeners {
		if r.Listen == listen {
			return r, true
		}
	}
	return frontendTLSPolicy{}, false
}
func (g *Gateway) frontendCertificateLocked(name string) (Spec, error) {
	for _, s := range g.state.Services {
		if s.Name == name && s.Kind == "certificate" && s.Enabled {
			return copySpec(s), nil
		}
	}
	return Spec{}, fail("frontend_tls_certificate_unavailable")
}
func (g *Gateway) StageFrontendTLSMaterial(p Principal, certificate string, version uint64, key []byte) (frontendTLSMaterial, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.frontendTLSOwnerLocked(p); e != nil {
		return frontendTLSMaterial{}, e
	}
	if version != g.state.Version {
		return frontendTLSMaterial{}, fail("config_conflict")
	}
	cert, e := g.frontendCertificateLocked(certificate)
	if e != nil {
		return frontendTLSMaterial{}, e
	}
	if g.frontendTLSProvider == nil {
		g.frontendTLSProvider, e = newFrontendTLSProvider()
		if e != nil {
			return frontendTLSMaterial{}, e
		}
	}
	public, e := g.frontendTLSProvider.stage(frontendTLSMaterialBinding{Owner: p.Actor, Certificate: certificate, Revision: g.state.Version + 1}, []byte(cert.CertificatePEM), key, g.now())
	if e != nil {
		return frontendTLSMaterial{}, e
	}
	if g.frontendTLSStages == nil {
		g.frontendTLSStages = map[string]frontendTLSStage{}
	}
	identityVersion := g.state.Identity.Version()
	g.frontendTLSStages[public.ID] = frontendTLSStage{public: public, binding: frontendTLSMaterialBinding{Owner: p.Actor, Certificate: certificate, Revision: g.state.Version + 1}, principal: p, version: version, identityVersion: identityVersion, certificateSHA256: cert.CertificateSHA256}
	for id, s := range g.frontendTLSStages {
		if !g.now().Before(s.public.Expires) {
			delete(g.frontendTLSStages, id)
		}
	}
	return public, nil
}
func (g *Gateway) ReadFrontendTLS(p Principal) (FrontendTLSState, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, false); e != nil {
		return FrontendTLSState{}, e
	}
	if !auditFullAccess(p) {
		return FrontendTLSState{}, fail("forbidden")
	}
	out := FrontendTLSState{CanManage: g.state.Identity != nil, PrivateKeyMaxBytes: 4096, Version: g.state.Version, Mode: "short-term-sealed-memory", Items: []FrontendTLSView{}, PairRenewal: g.pairRenewalStatusLocked()}
	viewed := map[string]bool{}
	for _, r := range g.state.TLSListeners {
		if viewed[r.Listen] {
			continue
		}
		viewed[r.Listen] = true
		group := g.frontendPoliciesLocked(r.Listen)
		check := r
		check.Enabled = true
		check.Pending = false
		_, materialError := g.frontendRuntimeLocked(check)
		available := materialError == nil
		status := "locked"
		if !r.Enabled {
			status = "stopped"
			if r.Locked {
				status = "locked"
			}
		} else if available {
			activeRules := false
			for _, spec := range g.state.Services {
				if frontendTLSService(spec) && spec.Listen == r.Listen && spec.Enabled {
					activeRules = true
				}
			}
			status = "ready"
			if activeRules {
				status = "failed"
				if g.grpcFrontendTLSActiveLocked(r) {
					status = "active"
				}
				if h := g.httpListeners[r.Listen]; h != nil && h.tlsEnabled && h.healthy() {
					if current := h.frontendTLS.Load(); current != nil && current.policy.Revision == r.Revision {
						status = "active"
					}
				}
			}
		}
		if r.Pending {
			status = "unknown"
		}
		for _, j := range g.state.Jobs {
			if j.ID == r.JobID && j.Status == "unknown" {
				status = "unknown"
			}
		}
		_, rules, eligible := g.frontendManualFrameLocked(r.Listen)
		var slots []FrontendTLSFileSlot
		if len(group) > 1 {
			for _, row := range group {
				if _, fileRules, ok := g.frontendCustodyFrameLocked(row); ok {
					slots = append(slots, FrontendTLSFileSlot{Host: frontendFileSlotHost(row), Hosts: append([]string{}, row.Hosts...), FileSource: row.FileSource, Automatic: row.FileAuto != nil, AutomaticPaused: g.frontendFileAutoPausedLocked(row, fileRules)})
				}
			}
		}
		out.Items = append(out.Items, FrontendTLSView{FileAutomaticPaused: eligible && g.frontendFileAutoPausedLocked(r, rules), FileSlots: slots, FileSource: r.FileSource, FileAutomatic: r.FileAuto != nil, ManualEligible: eligible, ManualRetained: eligible && r.ManualCustody != "", RedirectHosts: append([]string{}, r.RedirectHosts...), HTTPHosts: append([]string{}, r.HTTPHosts...), Listen: r.Listen, Certificate: r.Certificate, Fingerprint: r.CertificateSHA256, Revision: r.Revision, Status: status, Certificates: frontendPolicyReviews(group), Hosts: frontendPolicyHosts(group), MaterialAvailable: available, Enabled: r.Enabled})
	}
	return out, nil
}

// The runtime holds public chain and an opaque signer reference, not a plaintext key.
type frontendTLSRuntime struct {
	expires, validFrom time.Time
	policies           []frontendTLSPolicy
	policy             frontendTLSPolicy
	provider           *frontendTLSProvider
	native             *nativeSharedTLS
}

func (r *frontendTLSRuntime) live(now time.Time) bool {
	if r.native != nil {
		return r.native.ctx.Err() == nil
	}
	if !r.expires.IsZero() && (!now.Before(r.expires) || now.Before(r.validFrom)) {
		return false
	}
	if r.provider == nil {
		return false
	}
	r.provider.mu.RLock()
	defer r.provider.mu.RUnlock()
	if r.provider.closed {
		return false
	}
	rows := r.policies
	if len(rows) == 0 {
		rows = []frontendTLSPolicy{r.policy}
	}
	for _, row := range rows {
		entry := r.provider.entries[row.MaterialID]
		if entry == nil || entry.locked || entry.binding != row.materialBinding() || !now.Before(entry.public.Expires) {
			return false
		}
	}
	return true
}
func (r *frontendTLSRuntime) certificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello.Context().Err() != nil || !r.live(time.Now()) {
		return nil, fail("frontend_tls_unavailable")
	}
	if r.native != nil {
		return r.native.certificate(hello)
	}
	rows := r.policies
	if len(rows) == 0 {
		rows = []frontendTLSPolicy{r.policy}
	}
	var selected *frontendTLSPolicy
	rank := 0
	for index := range rows {
		for _, host := range rows[index].Hosts {
			if score := domainPatternRank(hello.ServerName, host); score > rank {
				rank = score
				selected = &rows[index]
			}
		}
	}
	if selected != nil {
		return r.provider.referenceCertificate(selected.MaterialID, selected.materialBinding(), time.Now())
	}
	return nil, fail("frontend_tls_hostname_mismatch")
}
func frontendHex(s string, n int) bool {
	raw, e := hex.DecodeString(s)
	return e == nil && len(raw) == n && s == strings.ToLower(s)
}

func validFrontendTLSCode(code string) bool {
	switch code {
	case "frontend_tls_approval_expired", "frontend_tls_authority_expired", "frontend_tls_unavailable", "frontend_tls_locked", "frontend_tls_material_invalid", "frontend_tls_certificate_unavailable", "frontend_tls_hostname_mismatch", "frontend_tls_state_invalid":
		return true
	}
	return false
}

// Wire identities are ASCII only, with canonical case and terminal-dot handling.
func frontendSNIEqual(actual, expected string) bool { return wireDomainEqual(actual, expected) }
