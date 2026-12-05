package core

import (
	"context"
	"net"
	"reflect"
	"strings"
	"unicode"
)

// Secondary members inherit only the rule's explicitly approved transport and
// network policy. Each original target identity and DNS pin set stays separate.
type BackendTarget struct {
	Target        string            `json:"target"`
	BackendDNS    *BackendDNSPolicy `json:"backendDNS,omitempty"`
	TLSServerName string            `json:"tlsServerName,omitempty"`
}
type BackendPoolPolicy struct {
	Mode            string          `json:"mode"`
	HealthPath      string          `json:"healthPath"`
	IntervalSeconds int             `json:"intervalSeconds"`
	TimeoutMillis   int             `json:"timeoutMillis"`
	Targets         []BackendTarget `json:"targets"`
}

func copyBackendPool(p *BackendPoolPolicy) *BackendPoolPolicy {
	if p == nil {
		return nil
	}
	c := *p
	c.Targets = append([]BackendTarget{}, p.Targets...)
	for i := range c.Targets {
		c.Targets[i].BackendDNS = copyBackendDNS(c.Targets[i].BackendDNS)
	}
	return &c
}
func backendSpecs(s Spec) []Spec {
	pool := s.BackendPool
	s.BackendPool = nil
	out := []Spec{s}
	if pool != nil {
		for _, t := range pool.Targets {
			v := s
			v.Target = t.Target
			v.BackendDNS = copyBackendDNS(t.BackendDNS)
			v.TLSServerName = t.TLSServerName
			out = append(out, v)
		}
	}
	return out
}
func hasBackendAuthority(s Spec) bool { return s.BackendDNS != nil || s.BackendPool != nil }
func validateBackendPoolShape(s Spec) error {
	p := s.BackendPool
	if p == nil {
		return nil
	}
	if s.Kind != "http" || httpAction(s) != "proxy" || len(p.Targets) < 1 || len(p.Targets) > 3 || (p.Mode != "primary" && p.Mode != "priority" && p.Mode != "round-robin") || p.IntervalSeconds < 2 || p.IntervalSeconds > 60 || p.TimeoutMillis < 100 || p.TimeoutMillis > 1000 {
		return fail("backend_pool_invalid")
	}
	path := p.HealthPath
	if len(path) < 1 || len(path) > 256 || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "?#%\\{}") || strings.Contains(path, "//") {
		return fail("backend_pool_invalid")
	}
	for _, r := range path {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r > 126 {
			return fail("backend_pool_invalid")
		}
	}
	for _, part := range strings.Split(path, "/") {
		if part == "." || part == ".." {
			return fail("backend_pool_invalid")
		}
	}
	return nil
}
func validateBackendPool(s Spec) error {
	if e := validateBackendPoolShape(s); e != nil {
		return e
	}
	if s.BackendPool == nil {
		return nil
	}
	seen := map[string]bool{}
	family := -1
	for _, v := range backendSpecs(s) {
		if e := validate(v); e != nil {
			return e
		}
		if seen[v.Target] {
			return fail("backend_pool_duplicate")
		}
		seen[v.Target] = true
		a, _, ok := targetEndpoint(v)
		if !ok {
			return fail("backend_pool_invalid")
		}
		f := 4
		if a.Is6() {
			f = 6
		}
		if family != -1 && family != f {
			return fail("backend_pool_family")
		}
		family = f
	}
	return nil
}
func (g *Gateway) observeBackendPool(p Principal, s Spec) (Spec, error) {
	if s.BackendPool == nil {
		return s, nil
	}
	s.BackendPool = copyBackendPool(s.BackendPool)
	// Validate shape before any DNS I/O; member pins are independently replaced
	// by observeBackendDNS and therefore cannot be checked as trusted input here.
	if len(s.BackendPool.Targets) < 1 || len(s.BackendPool.Targets) > 3 {
		return s, fail("backend_pool_invalid")
	}
	for i, v := range backendSpecs(s)[1:] {
		observed, _, e := g.observeBackendDNS(p, v)
		if e != nil {
			return s, e
		}
		s.BackendPool.Targets[i].Target = observed.Target
		s.BackendPool.Targets[i].BackendDNS = copyBackendDNS(observed.BackendDNS)
	}
	return s, nil
}
func (g *Gateway) backendPoolManagement(s Spec) error {
	if s.BackendPool == nil {
		return nil
	}
	for _, v := range backendSpecs(s)[1:] {
		if e := g.backendDNSManagement(v); e != nil {
			return e
		}
		if e := validateManagementPort(v, g.managementPort); e != nil {
			return e
		}
		if e := validateNetworkDeployment(v, g.privateNetworkBlocked, g.managementNetwork); e != nil {
			return e
		}
	}
	return nil
}
func stateHasBackendPool(s diskState) bool {
	for _, v := range s.Services {
		if v.BackendPool != nil {
			return true
		}
	}
	for _, snapshot := range s.Snapshots {
		for _, v := range snapshot.Services {
			if v.BackendPool != nil {
				return true
			}
		}
	}
	return false
}
func sameBackendPool(a, b Spec) bool { return reflect.DeepEqual(a.BackendPool, b.BackendPool) }
func preflightBackendPool(ctx context.Context, s Spec) error {
	for _, v := range backendSpecs(s) {
		if e := preflightTargetContext(ctx, v); e != nil {
			return e
		}
	}
	return nil
}

// Return every target edge, not only the currently selected primary.
func backendEdges(s Spec) []string {
	if isHTTPText(s) && validateHTTPText(s) == nil {
		return []string{}
	}
	out := []string{}
	for _, v := range backendSpecs(s) {
		if v.BackendDNS != nil {
			_, port, _ := net.SplitHostPort(v.Target)
			for _, a := range v.BackendDNS.Addresses {
				out = append(out, net.JoinHostPort(a, port))
			}
		} else {
			out = append(out, v.Target)
		}
	}
	return out
}
