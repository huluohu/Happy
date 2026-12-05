package core

import (
	"net"
	"strings"
)

// gRPC remains a dedicated listener, never an ordinary shared-HTTP service.
func isGRPCFrontendTLS(s Spec) bool  { return s.Kind == "grpc" && s.FrontendProtocol == "https" }
func frontendTLSService(s Spec) bool { return isHTTPService(s) || isGRPCFrontendTLS(s) }
func grpcFrontendHost(s Spec) string {
	host, port, e := net.SplitHostPort(s.HTTPHost)
	if e != nil {
		return ""
	}
	_, listenPort, e := net.SplitHostPort(s.Listen)
	if e != nil || port != listenPort || s.HTTPHost != net.JoinHostPort(host, port) {
		return ""
	}
	name, e := canonicalBusinessDomain(host)
	if e != nil || name != host || strings.Contains(host, "*") {
		return ""
	}
	return host
}
func (g *Gateway) prepareGRPCForwardLocked(s Spec) (*forward, error) {
	var frontend *frontendTLSRuntime
	policy, exists := g.frontendPolicyLocked(s.Listen)
	if isGRPCFrontendTLS(s) {
		if !exists {
			return nil, fail("frontend_tls_policy_required")
		}
		if len(policy.HTTPHosts)+len(policy.RedirectHosts) != 0 {
			return nil, fail("frontend_tls_protocol_conflict")
		}
		var e error
		frontend, e = g.frontendRuntimeLocked(policy)
		if e != nil {
			return nil, e
		}
	} else if exists {
		return nil, fail("frontend_tls_protocol_conflict")
	}
	rt, e := newGRPCRuntime(s, g.connectionBudget, frontend)
	if e != nil {
		return nil, e
	}
	f := &forward{grpc: rt, spec: copySpec(s), kind: "grpc", server: rt.server}
	if g.accessLogs != nil {
		f.server.Handler = g.accessLogs.wrap(s.Name, f.server.Handler)
	}
	return f, nil
}
func (g *Gateway) grpcFrontendTLSActiveLocked(policy frontendTLSPolicy) bool {
	for _, f := range g.forwards {
		if f.spec.Listen == policy.Listen && f.grpc != nil && f.grpc.frontend != nil && f.grpc.frontend.policy.Revision == policy.Revision && f.grpc.healthy() {
			return true
		}
	}
	return false
}

// Runs at the same approved configuration publication point as shared HTTP TLS.
// Certificate inventory disable/revocation must also close dedicated gRPC TLS.
func (g *Gateway) syncGRPCFrontendTLSLocked() {
	for _, f := range g.forwards {
		if f.grpc == nil || f.grpc.frontend == nil {
			continue
		}
		policy, ok := g.frontendPolicyLocked(f.spec.Listen)
		if !ok {
			g.stopFrontendListenerLocked(f.spec.Listen)
			continue
		}
		if _, e := g.frontendRuntimeLocked(policy); e != nil {
			g.stopFrontendListenerLocked(f.spec.Listen)
		}
	}
}
