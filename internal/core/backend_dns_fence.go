package core

import "sync/atomic"

// A service-level denial survives HTTP/TLS transport replacement. The callback
// only stores an immutable observation: never take Gateway.mu from a worker.
type backendDNSFence struct {
	reason atomic.Pointer[BackendDNSDiagnostic]
}

func cloneBackendDNSDiagnostic(d *BackendDNSDiagnostic) *BackendDNSDiagnostic {
	if d == nil {
		return nil
	}
	copy := *d
	if d.Observation != nil {
		o := *d.Observation
		o.Addresses = append([]string{}, o.Addresses...)
		o.CNAMEChain = append([]string(nil), o.CNAMEChain...)
		copy.Observation = &o
	}
	return &copy
}
func (f *backendDNSFence) block(d *BackendDNSDiagnostic) {
	f.reason.CompareAndSwap(nil, cloneBackendDNSDiagnostic(d))
}
func (g *Gateway) backendDNSFenceLocked(name string) *backendDNSFence {
	if g.backendDNSFences == nil {
		g.backendDNSFences = map[string]*backendDNSFence{}
	}
	f := g.backendDNSFences[name]
	if f == nil {
		f = &backendDNSFence{}
		g.backendDNSFences[name] = f
	}
	return f
}
func (g *Gateway) backendDNSActivationAllowedLocked(s Spec) bool {
	if s.BackendDNS == nil {
		return true
	}
	if unresolvedBackendDNSJob(g.state, s.Name) {
		return false
	}
	f := g.backendDNSFences[s.Name]
	return f == nil || f.reason.Load() == nil
}
func (g *Gateway) backendDNSPlanActivationLocked(plan Plan, jobID string) error {
	if plan.After.BackendDNS == nil || !plan.After.Enabled || plan.Before == nil || !plan.Before.Enabled {
		return nil
	}
	if unresolvedBackendDNSJob(g.state, plan.After.Name, jobID) {
		return fail("backend_dns_requires_stop")
	}
	if f := g.backendDNSFences[plan.After.Name]; f != nil && f.reason.Load() != nil {
		return fail("backend_dns_requires_stop")
	}
	f := g.forwards[plan.After.Name]
	if f == nil || f.backendDNS == nil || !f.healthy() {
		return fail("backend_dns_requires_stop")
	}
	return nil
}
