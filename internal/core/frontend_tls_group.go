package core

import (
	"encoding/json"
	"net"
	"sort"
)

func copyFrontendPolicies(rows []frontendTLSPolicy) []frontendTLSPolicy {
	out := append([]frontendTLSPolicy{}, rows...)
	for i := range out {
		out[i].RedirectHosts = append([]string{}, rows[i].RedirectHosts...)
		out[i].HTTPHosts = append([]string{}, rows[i].HTTPHosts...)
		out[i].Hosts = append([]string{}, out[i].Hosts...)
	}
	return out
}
func (g *Gateway) frontendPoliciesLocked(listen string) []frontendTLSPolicy {
	out := []frontendTLSPolicy{}
	for _, r := range g.state.TLSListeners {
		if r.Listen == listen {
			out = append(out, r)
		}
	}
	return copyFrontendPolicies(out)
}
func putFrontendPolicies(state *diskState, rows []frontendTLSPolicy) {
	if len(rows) == 0 {
		return
	}
	out := []frontendTLSPolicy{}
	for _, r := range state.TLSListeners {
		if r.Listen != rows[0].Listen {
			out = append(out, r)
		}
	}
	state.TLSListeners = append(out, copyFrontendPolicies(rows)...)
}
func frontendPolicyReviews(rows []frontendTLSPolicy) []FrontendTLSCertificateReview {
	out := []FrontendTLSCertificateReview{}
	for _, r := range rows {
		out = append(out, FrontendTLSCertificateReview{Certificate: r.Certificate, Fingerprint: r.CertificateSHA256, Hosts: append([]string{}, r.Hosts...)})
	}
	return out
}
func frontendPolicyHosts(rows []frontendTLSPolicy) []string {
	hosts := []string{}
	for _, r := range rows {
		hosts = append(hosts, r.Hosts...)
	}
	sort.Strings(hosts)
	return hosts
}
func frontendGroupSchema(state *diskState) {
	if state.Schema < 4 {
		state.Schema = 4
	}
	seen := map[string]bool{}
	for _, r := range state.TLSListeners {
		if seen[r.Listen] && state.Schema < 5 {
			state.Schema = 5
		}
		if len(r.HTTPHosts) > 0 && state.Schema < 6 {
			state.Schema = 6
		}
		if len(r.RedirectHosts) > 0 && state.Schema < 7 {
			state.Schema = 7
		}
		seen[r.Listen] = true
	}
	for _, s := range state.Services {
		if s.HTTPPlaintext != nil && state.Schema < 7 {
			state.Schema = 7
		}
	}
	domainPatternSchema(state)
}
func (g *Gateway) frontendRuleNamesLocked(listen string) ([]string, []string, Spec, error) {
	hosts, rules := []string{}, []string{}
	seen := map[string]bool{}
	var first Spec
	for _, s := range g.state.Services {
		if s.Listen != listen {
			continue
		}
		if !frontendTLSService(s) || s.HTTPHost == "" {
			return nil, nil, first, fail("frontend_tls_host_required")
		}
		host, _, e := net.SplitHostPort(s.HTTPHost)
		if e != nil || host == g.managementHost || domainPatternRank(g.managementHost, host) == 1 {
			return nil, nil, first, fail("frontend_tls_hostname_mismatch")
		}
		if first.Name == "" {
			first = copySpec(s)
		}
		rules = append(rules, s.Name)
		if !seen[host] {
			seen[host] = true
			hosts = append(hosts, host)
		}
	}
	sort.Strings(hosts)
	sort.Strings(rules)
	if len(rules) == 0 {
		return nil, nil, first, fail("frontend_tls_listener_missing")
	}
	return hosts, rules, first, nil
}
func (g *Gateway) frontendMaterialLocked(p Principal, cert Spec, id string, previous []frontendTLSPolicy) (frontendTLSMaterial, frontendTLSMaterialBinding, error) {
	var material frontendTLSMaterial
	var binding frontendTLSMaterialBinding
	for _, old := range previous {
		if old.Certificate == cert.Name && old.CertificateSHA256 == cert.CertificateSHA256 && (id == "" || id == old.MaterialID) {
			material = frontendTLSMaterial{ID: old.MaterialID, Fingerprint: old.LeafSHA256, SPKI: old.SPKI}
			binding = old.materialBinding()
			break
		}
	}
	if material.ID == "" {
		stage, ok := g.frontendTLSStages[id]
		if !ok {
			return material, binding, fail("frontend_tls_material_missing")
		}
		if stage.principal.authority != p.authority || stage.principal.Actor != p.Actor || stage.principal.Session != p.Session || stage.version != g.state.Version || stage.identityVersion != g.state.Identity.Version() || stage.binding.Certificate != cert.Name || stage.certificateSHA256 != cert.CertificateSHA256 || !g.now().Before(stage.public.Expires) {
			return material, binding, fail("approval_binding")
		}
		material, binding = stage.public, stage.binding
	}
	if g.frontendTLSProvider == nil {
		return material, binding, fail("frontend_tls_locked")
	}
	lease, e := g.frontendTLSProvider.acquire(material.ID, binding, g.now())
	if e != nil {
		return material, binding, e
	}
	lease.close()
	return material, binding, nil
}
func (g *Gateway) frontendTLSProposalSetLocked(p Principal, d FrontendTLSDraft) ([]frontendTLSPolicy, FrontendTLSReview, Spec, error) {
	previous := g.frontendPoliciesLocked(d.Listen)
	var review FrontendTLSReview
	var first Spec
	hosts, rules, first, e := g.frontendRuleNamesLocked(d.Listen)
	// Explicit listener stop remains available even after all profiles moved away.
	if e != nil && d.Enabled {
		return nil, review, first, e
	}
	if e != nil {
		rules = []string{}
	}
	for _, service := range g.state.Services {
		if service.Listen == d.Listen && isGRPCFrontendTLS(service) && (len(d.HTTPHosts)+len(d.RedirectHosts) != 0) {
			return nil, review, first, fail("frontend_tls_protocol_conflict")
		}
	}
	if d.Enabled {
		d, e = canonicalFrontendDomainDraft(d, hosts)
		if e != nil {
			return nil, review, first, fail("frontend_tls_hostname_mismatch")
		}
	}
	rows := []frontendTLSPolicy{}
	if !d.Enabled {
		if len(previous) == 0 || len(d.Certificates) > 0 || d.Certificate != "" && d.Certificate != previous[0].Certificate || d.MaterialID != "" && d.MaterialID != previous[0].MaterialID {
			return nil, review, first, fail("frontend_tls_listener_missing")
		}
		rows = copyFrontendPolicies(previous)
		for i := range rows {
			rows[i].Enabled = false
			rows[i].ManualCustody = ""
			rows[i].FileSource = ""
			rows[i].FileAuto = nil
			rows[i].Locked = rows[i].Locked || d.Lock
			rows[i].Pending = false
			rows[i].JobID = ""
			rows[i].Revision = g.state.Version + 1
		}
	} else {
		if len(previous) > 0 && len(previous[0].HTTPHosts) > 0 && d.HTTPHosts == nil {
			return nil, review, first, fail("frontend_tls_mixed_required")
		}
		if len(previous) > 0 && len(previous[0].RedirectHosts) > 0 && d.RedirectHosts == nil {
			return nil, review, first, fail("frontend_tls_upgrade_required")
		}
		if len(d.HTTPHosts)+len(d.RedirectHosts) > 128 {
			return nil, review, first, fail("frontend_tls_invalid")
		}
		allowedHTTP := map[string]bool{}
		for _, host := range hosts {
			allowedHTTP[host] = true
		}
		seenHTTP := map[string]bool{}
		for _, host := range append(append([]string{}, d.HTTPHosts...), d.RedirectHosts...) {
			if !allowedHTTP[host] || seenHTTP[host] {
				return nil, review, first, fail("frontend_tls_hostname_mismatch")
			}
			seenHTTP[host] = true
		}
		entries := append([]FrontendTLSCertificateDraft{}, d.Certificates...)
		if len(entries) == 0 {
			if len(previous) > 1 {
				return nil, review, first, fail("frontend_tls_sni_required")
			}
			entries = []FrontendTLSCertificateDraft{{Certificate: d.Certificate, MaterialID: d.MaterialID, Hosts: hosts}}
		} else if d.Certificate != "" || d.MaterialID != "" {
			return nil, review, first, fail("frontend_tls_invalid")
		}
		if len(entries) < 1 || len(entries) > 16 {
			return nil, review, first, fail("frontend_tls_invalid")
		}
		seenHosts, seenCerts := map[string]bool{}, map[string]bool{}
		allowed := map[string]bool{}
		for _, host := range hosts {
			allowed[host] = true
		}
		// Normalize first, then preflight the complete set before any certificate
		// parsing or private material lookup, so a missing stage cannot hide a conflict.
		preflightHosts, preflightCerts := map[string]bool{}, map[string]bool{}
		for _, entry := range entries {
			if preflightCerts[entry.Certificate] || len(entry.Hosts) == 0 || len(entry.Hosts) > 128 {
				return nil, review, first, fail("frontend_tls_invalid")
			}
			preflightCerts[entry.Certificate] = true
			for _, host := range entry.Hosts {
				if !allowed[host] || preflightHosts[host] {
					return nil, review, first, fail("frontend_tls_hostname_mismatch")
				}
				preflightHosts[host] = true
			}
		}
		if len(preflightHosts) != len(hosts) {
			return nil, review, first, fail("frontend_tls_hostname_mismatch")
		}
		for _, entry := range entries {
			if seenCerts[entry.Certificate] || len(entry.Hosts) == 0 || len(entry.Hosts) > 128 {
				return nil, review, first, fail("frontend_tls_invalid")
			}
			seenCerts[entry.Certificate] = true
			cert, e := g.frontendCertificateLocked(entry.Certificate)
			if e != nil {
				return nil, review, first, e
			}
			parsed, e := parsePublicCertificates([]byte(cert.CertificatePEM))
			if e != nil {
				return nil, review, first, fail("frontend_tls_certificate_unavailable")
			}
			for _, c := range parsed {
				if g.now().Before(c.NotBefore) || !g.now().Before(c.NotAfter) {
					return nil, review, first, fail("frontend_tls_certificate_unavailable")
				}
			}
			exact := append([]string{}, entry.Hosts...)
			sort.Strings(exact)
			for _, host := range exact {
				if !allowed[host] || seenHosts[host] || !certCoversPattern(parsed[0], host) {
					return nil, review, first, fail("frontend_tls_hostname_mismatch")
				}
				seenHosts[host] = true
			}
			material, binding, e := g.frontendMaterialLocked(p, cert, entry.MaterialID, previous)
			if e != nil {
				return nil, review, first, e
			}
			redirect := append([]string{}, d.RedirectHosts...)
			sort.Strings(redirect)
			plain := append([]string{}, d.HTTPHosts...)
			sort.Strings(plain)
			rows = append(rows, frontendTLSPolicy{RedirectHosts: redirect, HTTPHosts: plain, Listen: d.Listen, Certificate: cert.Name, CertificateSHA256: cert.CertificateSHA256, LeafSHA256: material.Fingerprint, SPKI: material.SPKI, MaterialID: material.ID, MaterialOwner: binding.Owner, MaterialRevision: binding.Revision, Revision: g.state.Version + 1, Hosts: exact, Enabled: true})
		}
		if len(seenHosts) != len(hosts) {
			return nil, review, first, fail("frontend_tls_hostname_mismatch")
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].Certificate < rows[j].Certificate })
	}
	primary := rows[0]
	review = FrontendTLSReview{RedirectHosts: append([]string{}, primary.RedirectHosts...), PreviousRedirectHosts: []string{}, Routes: []FrontendTLSRouteReview{}, HTTPHosts: append([]string{}, primary.HTTPHosts...), PreviousHTTPHosts: []string{}, Listen: d.Listen, Certificate: primary.Certificate, Fingerprint: primary.CertificateSHA256, Hosts: frontendPolicyHosts(rows), Services: rules, Enabled: d.Enabled, Lock: d.Lock, MaterialLifetime: "process-only", Certificates: frontendPolicyReviews(rows), PreviousCertificates: frontendPolicyReviews(previous), PreviousMode: "http"}
	if len(previous) > 0 {
		review.PreviousRedirectHosts = append([]string{}, previous[0].RedirectHosts...)
		review.PreviousHTTPHosts = append([]string{}, previous[0].HTTPHosts...)
		review.PreviousCertificate = previous[0].Certificate
		review.PreviousFingerprint = previous[0].CertificateSHA256
		review.PreviousMode = "https"
		if !previous[0].Enabled {
			review.PreviousMode = "stopped"
		}
		if previous[0].Pending {
			review.PreviousMode = "unknown"
		}
	} else if first.FrontendProtocol == "https" {
		review.PreviousMode = "unbound"
	}
	for _, spec := range g.state.Services {
		if !frontendTLSService(spec) || spec.Listen != d.Listen {
			continue
		}
		old := "deny"
		if len(previous) > 0 {
			old = frontendPlaintextMode(previous[0], spec)
		} else if spec.FrontendProtocol != "https" {
			old = "allow"
		}
		mode := "deny"
		if d.Enabled {
			mode = frontendPlaintextMode(primary, spec)
		}
		review.Routes = append(review.Routes, FrontendTLSRouteReview{Service: spec.Name, Host: spec.HTTPHost, Prefix: httpRoutePrefix(spec), Enabled: spec.Enabled, Plaintext: mode, PreviousPlaintext: old, Query: upgradeQuery(spec)})
	}
	sort.Slice(review.Routes, func(i, j int) bool { return review.Routes[i].Service < review.Routes[j].Service })
	return rows, review, first, nil
}
func frontendPolicySetDigest(rows []frontendTLSPolicy, review FrontendTLSReview) string {
	raw, _ := json.Marshal(struct {
		Policies []frontendTLSPolicy
		Review   FrontendTLSReview
	}{rows, review})
	return certificateHash(raw)
}
func copyFrontendReviews(rows []FrontendTLSCertificateReview) []FrontendTLSCertificateReview {
	out := append([]FrontendTLSCertificateReview{}, rows...)
	for i := range out {
		out[i].Hosts = append([]string{}, out[i].Hosts...)
	}
	return out
}
func (g *Gateway) frontendAcquireSetLocked(rows []frontendTLSPolicy, activate bool) error {
	if g.frontendTLSProvider == nil {
		return fail("frontend_tls_locked")
	}
	for _, r := range rows {
		lease, e := g.frontendTLSProvider.acquire(r.MaterialID, r.materialBinding(), g.now())
		if e != nil {
			return e
		}
		lease.close()
	}
	if activate {
		for _, r := range rows {
			if e := g.frontendTLSProvider.activate(r.MaterialID, r.materialBinding(), g.now()); e != nil {
				return e
			}
		}
	}
	return nil
}
func (g *Gateway) frontendReleaseUnreferencedLocked(old []frontendTLSPolicy, lock bool) {
	for _, r := range old {
		referenced := false
		for _, current := range g.state.TLSListeners {
			if current.MaterialID == r.MaterialID {
				referenced = true
			}
		}
		if !referenced && g.frontendTLSProvider != nil {
			if lock {
				g.frontendTLSProvider.lock(r.MaterialID)
			} else {
				g.frontendTLSProvider.retire(r.MaterialID, g.now())
			}
			delete(g.frontendTLSStages, r.MaterialID)
		}
	}
}
