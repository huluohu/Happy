package core

import "net"

func protectedFrontendServices(services []Spec) bool {
	for _, s := range services {
		if s.FrontendProtocol == "https" {
			return true
		}
	}
	return false
}
func markFrontendHTTPS(services []Spec, listen string) []Spec {
	out := make([]Spec, len(services))
	for i, s := range services {
		out[i] = copySpec(s)
		if frontendTLSService(s) && s.Listen == listen {
			out[i].FrontendProtocol = "https"
		}
	}
	return out
}
func (g *Gateway) frontendSpecLocked(p Principal, s *Spec) error {
	if s.Kind == "certificate" {
		for _, r := range g.state.TLSListeners {
			if r.Certificate == s.Name && r.Enabled {
				if !auditFullAccess(p) {
					return fail("forbidden")
				}
				if s.Enabled && s.CertificateSHA256 != r.CertificateSHA256 {
					return fail("frontend_tls_certificate_in_use")
				}
			}
		}
	}

	for _, old := range g.state.Services {
		if old.Name == s.Name && old.HTTPPlaintext != nil && s.HTTPPlaintext == nil {
			return fail("http_plaintext_policy_required")
		}
		if old.Name == s.Name && old.FrontendProtocol == "https" {
			if !isHTTPService(*s) && s.Kind != "grpc" {
				return fail("frontend_tls_protocol_conflict")
			}
			s.FrontendProtocol = "https"
		}
	}
	policy, exists := g.frontendPolicyLocked(s.Listen)
	if s.HTTPPlaintext != nil {
		s.FrontendProtocol = "https"
	}
	if exists {
		// A plaintext gRPC service must never inherit TLS implicitly. Its exact
		// approved hostname/port pair is a required, explicit service intent.
		if s.Kind == "grpc" && !isGRPCFrontendTLS(*s) {
			return fail("frontend_tls_protocol_conflict")
		}
		if !isHTTPService(*s) && s.Kind != "grpc" {
			if s.Enabled {
				return fail("frontend_tls_protocol_conflict")
			}
		} else {
			s.FrontendProtocol = "https"
		}
	}
	if s.FrontendProtocol != "https" {
		return nil
	}
	if g.state.Identity == nil {
		return fail("identity_uninitialized")
	}
	if !s.Enabled {
		return nil
	}
	if !exists {
		return fail("frontend_tls_policy_required")
	}
	if !policy.Enabled || policy.Pending {
		return fail("frontend_tls_locked")
	}
	host, _, e := net.SplitHostPort(s.HTTPHost)
	if e != nil {
		return fail("frontend_tls_host_required")
	}
	allowed := false
	for _, row := range g.frontendPoliciesLocked(s.Listen) {
		for _, h := range row.Hosts {
			if host == h {
				allowed = true
			}
		}
	}
	if !allowed {
		return fail("frontend_tls_policy_required")
	}
	if _, e = g.frontendRuntimeLocked(policy); e != nil {
		return e
	}
	return nil
}
