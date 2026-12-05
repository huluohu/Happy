package core

import (
	"net"
	"net/netip"
	"reflect"
	"strconv"
)

// NetworkPolicy is an explicit per-service approval, never a deployment-wide
// enable switch. CIDRs identify socket peers, not people or pre-NAT addresses.
type NetworkPolicy struct {
	Mode           string   `json:"mode"`
	SourceCIDRs    []string `json:"sourceCIDRs"`
	TargetIPv6CIDR string   `json:"targetIPv6CIDR,omitempty"`
	TargetCIDR     string   `json:"targetCIDR"`
	HTTPAuthority  string   `json:"httpAuthority,omitempty"`
}

var privateBlocks = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}

// PrivateNetworkPrefix validates a canonical wholly RFC1918 deployment network.
// Unlike a service source list, it does not accept the loopback exception.
func PrivateNetworkPrefix(raw string) (netip.Prefix, bool) {
	p, ok := privatePrefix(raw)
	return p, ok && privateIPv4(p.Addr())
}
func validateNetworkDeployment(s Spec, blocked bool, management netip.Prefix) error {
	if s.Network == nil && !grpcPrivateScope(s) {
		return nil
	}
	if blocked {
		return fail("network_management_policy_required")
	}
	if management.IsValid() && grpcPrivateScope(s) {
		listen, _, _ := literalEndpoint(s.Listen)
		if management.Contains(listen) || grpcPrivatePrefix(s.GRPC.UpstreamCIDR).Overlaps(management) {
			return fail("network_management_network_reserved")
		}
		for _, source := range s.GRPC.FrontendSourceCIDRs {
			if grpcPrivatePrefix(source).Overlaps(management) {
				return fail("network_management_network_reserved")
			}
		}
	}
	if s.Network == nil {
		return nil
	}
	if management.IsValid() {
		for _, raw := range []string{s.Listen, s.Target} {
			a, _, ok := parseLiteralEndpoint(raw)
			if ok && management.Contains(a) {
				return fail("network_management_network_reserved")
			}
		}
		for _, raw := range s.Network.SourceCIDRs {
			p, ok := privatePrefix(raw)
			if ok && p.Overlaps(management) {
				return fail("network_management_network_reserved")
			}
		}
	}
	return nil
}
func (g *Gateway) CanConfigurePrivateNetwork(p Principal) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.authorizeLocked(p, false) == nil && !g.privateNetworkBlocked && !g.state.WriteBlocked && g.state.Identity != nil && p.Role == "owner" && !p.Scoped
}
func (g *Gateway) PrivateNetworkBlocked() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.privateNetworkBlocked
}

func privateIPv4(a netip.Addr) bool {
	if !a.Is4() {
		return false
	}
	for _, block := range privateBlocks {
		if block.Contains(a) {
			return true
		}
	}
	return false
}
func privatePrefix(raw string) (netip.Prefix, bool) {
	p, e := netip.ParsePrefix(raw)
	if e != nil || !p.Addr().Is4() || p != p.Masked() || p.String() != raw {
		return netip.Prefix{}, false
	}
	if raw == "127.0.0.1/32" {
		return p, true
	}
	for _, block := range privateBlocks {
		if p.Bits() >= block.Bits() && block.Contains(p.Addr()) {
			return p, true
		}
	}
	return netip.Prefix{}, false
}
func literalEndpoint(raw string) (netip.Addr, int, bool) {
	a, n, ok := parseLiteralEndpoint(raw)
	return a, n, ok && n >= 1024
}

// Parsing is distinct from permission. Management guards must see standard
// upstream ports too; listeners and non-HTTP protocols keep high ports only.
func parseLiteralEndpoint(raw string) (netip.Addr, int, bool) {
	host, port, e := net.SplitHostPort(raw)
	n, ne := strconv.Atoi(port)
	a, ae := netip.ParseAddr(host)
	if e != nil || ne != nil || ae != nil || !a.Is4() || a.String() != host || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return netip.Addr{}, 0, false
	}
	return a, n, true
}
func targetEndpoint(s Spec) (netip.Addr, int, bool) {
	if s.BackendDNS != nil {
		return backendDNSTarget(s)
	}
	a, p, ok := parseLiteralEndpoint(s.Target)
	if isPortForward(s) {
		a, p, ok = parseBackendEndpoint(s.Target)
	}
	if serviceKind(s) == "http" && httpAction(s) == "proxy" {
		a, p, ok = parseBackendEndpoint(s.Target)
	}
	return a, p, ok && (p >= 1024 || serviceKind(s) == "http" && (p == 80 || p == 443))
}
func validateNetwork(s Spec) error {
	n := s.Network
	if n == nil {
		return nil
	}
	if (s.Kind != "" && s.Kind != "tcp" && s.Kind != "http" && s.Kind != "udp" && s.Kind != "static" && s.Kind != "webdav") || n.Mode != "private-v1" || len(n.SourceCIDRs) < 1 || len(n.SourceCIDRs) > 8 {
		return fail("network_invalid")
	}
	listen, port, ok := literalEndpoint(s.Listen)
	if !ok || !privateIPv4(listen) {
		return fail("network_invalid")
	}
	if s.Kind == "webdav" || s.Kind == "static" || isHTTPText(s) && validateHTTPText(s) == nil {
		if s.Target != "" || n.TargetCIDR != "" || n.TargetIPv6CIDR != "" {
			return fail("network_invalid")
		}
	} else {
		target, _, ok := targetEndpoint(s)
		if !ok || (!privateBackendAddress(target) || serviceKind(s) != "http" && target.Is6()) {
			return fail("network_invalid")
		}
		targetRange, ok := privatePrefix(n.TargetCIDR)
		if s.Kind == "http" {
			targetRange, ok = backendPrivatePrefix(n.TargetCIDR)
		}
		if n.TargetIPv6CIDR != "" && (s.Kind != "http" || s.BackendDNS == nil || backendFamily(s.BackendDNS) != "dual") {
			return fail("network_invalid")
		}
		if s.BackendDNS != nil && backendFamily(s.BackendDNS) == "dual" {
			extra, valid := backendPrivatePrefix(n.TargetIPv6CIDR)
			if !ok || !targetRange.Addr().Is4() || !valid || !extra.Addr().Is6() {
				return fail("network_invalid")
			}
		}
		if !ok || !backendTargetNetwork(s, target) {
			return fail("network_invalid")
		}
	}
	seen := map[string]bool{}
	for _, source := range n.SourceCIDRs {
		if _, ok := privatePrefix(source); !ok || seen[source] {
			return fail("network_invalid")
		}
		seen[source] = true
	}
	if n.HTTPAuthority != "" {
		a, p, ok := literalEndpoint(n.HTTPAuthority)
		if !isHTTPService(s) || !ok || p != port || (!privateIPv4(a) && a.String() != "127.0.0.1") {
			return fail("network_invalid")
		}
	}
	return nil
}
func validateManagementPort(s Spec, port int) error {
	if s.BackendPool != nil {
		for _, v := range backendSpecs(s) {
			if e := validateManagementPort(v, port); e != nil {
				return e
			}
		}
		return nil
	}
	if !needsManagementGuard(s) {
		return nil
	}
	listen, ok := managementLiteralEndpoint(s.Listen)
	if !ok {
		return fail("network_invalid")
	}
	if s.Kind == "webdav" || s.Kind == "static" || isHTTPText(s) && validateHTTPText(s) == nil {
		if listen == port {
			return fail("network_management_port_reserved")
		}
		return nil
	}
	_, target, ok := targetEndpoint(s)
	if !ok {
		return fail("network_invalid")
	}
	if listen == port || target == port {
		return fail("network_management_port_reserved")
	}
	if s.Kind == "grpc" && s.GRPC != nil {
		for _, route := range s.GRPC.ServiceRoutes {
			_, target, ok := literalEndpoint(route.Target)
			if !ok {
				return fail("network_invalid")
			}
			if target == port {
				return fail("network_management_port_reserved")
			}
		}
	}
	return nil
}

// Include every approved named gRPC route in the same conservative
// management-port graph, not just the route's main configured target.
func managementGuardBackends(s Spec) []Spec {
	out := backendSpecs(s)
	if s.Kind == "grpc" && s.GRPC != nil {
		for _, route := range s.GRPC.ServiceRoutes {
			member := s
			member.Target = route.Target
			out = append(out, member)
		}
	}
	return out
}

// Match ports conservatively across local IP aliases. Check the resulting whole
// graph on every edit, including edits to an ordinary loopback intermediary.
func validatePrivateManagementChains(services []Spec, management int) error {
	var visit func(Spec, map[string]bool) bool
	visit = func(s Spec, seen map[string]bool) bool {
		if seen[s.Name] {
			return false
		}
		seen[s.Name] = true
		for _, member := range managementGuardBackends(s) {
			_, port, ok := targetEndpoint(member)
			if !ok {
				continue
			}
			if port == management {
				return true
			}
			for _, next := range services {
				if !next.Enabled || isPassive(next) {
					continue
				}
				listen, ok := managementLiteralEndpoint(next.Listen)
				if ok && listen == port && visit(next, seen) {
					return true
				}
			}
		}
		return false
	}
	for _, s := range services {
		if needsManagementGuard(s) && s.Enabled && visit(s, map[string]bool{}) {
			return fail("network_management_port_reserved")
		}
	}
	return nil
}
func (g *Gateway) networkOwnerLocked(p Principal, s Spec) error {
	if e := g.wolConfigurationOwnerLocked(p, s); e != nil {
		return e
	}
	if e := g.backendPoolManagement(s); e != nil {
		return e
	}
	if e := validateNetworkDeployment(s, g.privateNetworkBlocked, g.managementNetwork); e != nil {
		return e
	}
	required := s.Network != nil || grpcPrivateScope(s) || hasBackendAuthority(s) || requiresBackendIPv6(s)
	for _, old := range g.state.Services {
		if old.Name == s.Name && (old.Network != nil || grpcPrivateScope(old) || hasBackendAuthority(old) || requiresBackendIPv6(old)) {
			required = true
		}
	}
	if required && (g.state.Identity == nil || p.IdentityEpoch == "" || p.Role != "owner" || p.Scoped) {
		return fail("network_owner_required")
	}
	return nil
}
func networkChanged(a, b Spec) bool {
	if a.BackendPool != nil || b.BackendPool != nil {
		return !sameBackendPool(a, b) || a.Target != b.Target || a.Listen != b.Listen || serviceKind(a) != serviceKind(b) || !reflect.DeepEqual(a.Network, b.Network) || !backendDNSPolicyEqual(a, b)
	}
	if requiresBackendIPv6(a) || requiresBackendIPv6(b) {
		return a.Target != b.Target || a.Listen != b.Listen || serviceKind(a) != serviceKind(b) || !reflect.DeepEqual(a.Network, b.Network) || !backendDNSPolicyEqual(a, b)
	}
	return !backendDNSPolicyEqual(a, b) && (a.BackendDNS != nil || b.BackendDNS != nil) || (a.Network != nil || b.Network != nil) && (a.Target != b.Target || a.Listen != b.Listen || serviceKind(a) != serviceKind(b) || !reflect.DeepEqual(a.Network, b.Network))
}
func copyNetwork(n *NetworkPolicy) *NetworkPolicy {
	if n == nil {
		return nil
	}
	out := *n
	out.SourceCIDRs = append([]string(nil), n.SourceCIDRs...)
	return &out
}

// sourceAdmission freezes validated prefixes before any listener worker exists.
// A nil result keeps the original transport-specific loopback behavior.
func sourceAdmission(s Spec) func(net.Addr) bool {
	if s.Network == nil {
		return nil
	}
	prefixes := make([]netip.Prefix, 0, len(s.Network.SourceCIDRs))
	for _, raw := range s.Network.SourceCIDRs {
		p, ok := privatePrefix(raw)
		if !ok {
			return func(net.Addr) bool { return false }
		}
		prefixes = append(prefixes, p)
	}
	return func(peer net.Addr) bool {
		if peer == nil {
			return false
		}
		a, e := netip.ParseAddrPort(peer.String())
		if e != nil || !a.Addr().Is4() {
			return false
		}
		for _, p := range prefixes {
			if p.Contains(a.Addr()) {
				return true
			}
		}
		return false
	}
}
