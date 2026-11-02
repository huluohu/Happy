package core

import (
	"net"
	"net/netip"
	"strconv"
)

var locallyAssignedIPv6 = netip.MustParsePrefix("fd00::/8")

func nativeBackendAddress(raw string) (netip.Addr, bool) {
	a, e := netip.ParseAddr(raw)
	return a, e == nil && a.Zone() == "" && !a.Is4In6() && a.String() == raw
}
func privateBackendIPv6(a netip.Addr) bool {
	return a.Is6() && !a.Is4In6() && a.Zone() == "" && locallyAssignedIPv6.Contains(a)
}
func loopbackBackend(a netip.Addr) bool { return a.String() == "127.0.0.1" || a.String() == "::1" }
func privateBackendAddress(a netip.Addr) bool {
	return privateIPv4(a) || privateBackendIPv6(a) || loopbackBackend(a)
}
func parseBackendEndpoint(raw string) (netip.Addr, int, bool) {
	host, port, e := net.SplitHostPort(raw)
	a, ok := nativeBackendAddress(host)
	n, ne := strconv.Atoi(port)
	return a, n, e == nil && ne == nil && ok && n >= 1 && n <= 65535 && strconv.Itoa(n) == port && net.JoinHostPort(host, port) == raw
}
func backendPrivatePrefix(raw string) (netip.Prefix, bool) {
	if p, ok := privatePrefix(raw); ok {
		return p, true
	}
	p, e := netip.ParsePrefix(raw)
	if e != nil || p.String() != raw || p != p.Masked() || p.Addr().Zone() != "" || p.Addr().Is4In6() {
		return netip.Prefix{}, false
	}
	return p, p.String() == "::1/128" || p.Bits() >= 8 && privateBackendIPv6(p.Addr())
}
func backendFamily(p *BackendDNSPolicy) string {
	if p == nil || p.Family == "" {
		return "ipv4"
	}
	return p.Family
}
func backendFamilyAllows(p *BackendDNSPolicy, a netip.Addr) bool {
	f := backendFamily(p)
	return f == "dual" || f == "ipv4" && a.Is4() || f == "ipv6" && a.Is6() && !a.Is4In6()
}
func selectedBackendAddress(p *BackendDNSPolicy) (netip.Addr, bool) {
	if p == nil || len(p.Addresses) == 0 {
		return netip.Addr{}, false
	}
	prefer6 := backendFamily(p) == "ipv6" || backendFamily(p) == "dual" && p.PreferIPv6
	for _, raw := range p.Addresses {
		a, ok := nativeBackendAddress(raw)
		if ok && a.Is6() == prefer6 {
			return a, true
		}
	}
	a, ok := nativeBackendAddress(p.Addresses[0])
	return a, ok
}
func backendTargetNetwork(s Spec, a netip.Addr) bool {
	if s.Network == nil {
		return loopbackBackend(a)
	}
	prefix, ok := backendPrivatePrefix(s.Network.TargetCIDR)
	if ok && prefix.Contains(a) {
		return true
	}
	if a.Is6() && s.Network.TargetIPv6CIDR != "" {
		prefix, ok = backendPrivatePrefix(s.Network.TargetIPv6CIDR)
		return ok && prefix.Addr().Is6() && prefix.Contains(a)
	}
	return false
}
func backendTCPNetwork(a netip.Addr) string {
	if a.Is6() {
		return "tcp6"
	}
	return "tcp4"
}
func requiresBackendIPv6(s Spec) bool {
	if serviceKind(s) != "http" {
		return false
	}
	if a, _, ok := parseBackendEndpoint(s.Target); ok && a.Is6() {
		return true
	}
	if s.Network != nil && (s.Network.TargetIPv6CIDR != "" || isIPv6Prefix(s.Network.TargetCIDR)) {
		return true
	}
	if p := s.BackendDNS; p != nil {
		if p.Family != "" || p.PreferIPv6 {
			return true
		}
		if a, _, ok := parseBackendEndpoint(p.Resolver); ok && a.Is6() {
			return true
		}
		for _, raw := range p.Addresses {
			a, ok := nativeBackendAddress(raw)
			if ok && a.Is6() {
				return true
			}
		}
	}
	return false
}
func isIPv6Prefix(raw string) bool { p, e := netip.ParsePrefix(raw); return e == nil && p.Addr().Is6() }
func stateHasIPv6Backend(s diskState) bool {
	for _, v := range s.Services {
		if requiresBackendIPv6(v) {
			return true
		}
	}
	for _, snapshot := range s.Snapshots {
		for _, v := range snapshot.Services {
			if requiresBackendIPv6(v) {
				return true
			}
		}
	}
	return false
}
