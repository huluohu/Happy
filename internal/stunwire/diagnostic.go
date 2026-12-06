package stunwire

import (
	"context"
	"net"
	"net/netip"
	"time"
)

// Deliberately conservative special-use exclusions, not a routing or provider registry.
var diagnosticPublicExcluded = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

var diagnosticPublicV6 = netip.MustParsePrefix("2000::/3")

func diagnosticEndpoint(scope, server string) (netip.AddrPort, error) {
	if scope == "loopback" {
		return Endpoint(server)
	}
	endpoint, err := netip.ParseAddrPort(server)
	if err != nil || endpoint.String() != server || endpoint.Port() < 1024 {
		return netip.AddrPort{}, problem("stun_invalid")
	}
	addr := endpoint.Addr()
	if addr.Zone() != "" || addr.Is4In6() || !addr.IsGlobalUnicast() {
		return netip.AddrPort{}, problem("stun_invalid")
	}
	switch scope {
	case "private":
		if addr.IsPrivate() {
			return endpoint, nil
		}
	case "public":
		if !addr.IsPrivate() && (addr.Is4() || diagnosticPublicV6.Contains(addr)) {
			for _, p := range diagnosticPublicExcluded {
				if p.Contains(addr) {
					return netip.AddrPort{}, problem("stun_invalid")
				}
			}
			return endpoint, nil
		}
	}
	return netip.AddrPort{}, problem("stun_invalid")
}

// Diagnose tries one Binding transaction against the exact, explicitly scoped
// address. Management operations still use the original loopback-only entry points.
func Diagnose(ctx context.Context, scope, transport, server string) (Observation, error) {
	return DiagnoseFrom(ctx, scope, transport, server, "")
}

// DiagnoseFrom optionally binds an exact local source address before dialing.
func DiagnoseFrom(ctx context.Context, scope, transport, server, source string) (Observation, error) {
	endpoint, err := diagnosticEndpoint(scope, server)
	if err != nil || ctx == nil {
		return Observation{}, problem("stun_invalid")
	}
	src, err := diagnosticSource(scope, endpoint, source)
	if err != nil {
		return Observation{}, err
	}
	switch transport {
	case "tcp":
		var local *net.TCPAddr
		if src.IsValid() {
			local = net.TCPAddrFromAddrPort(netip.AddrPortFrom(src, 0))
		}
		return probeTCPFrom(ctx, endpoint, 2*time.Second, nil, local)
	case "udp":
		return probeUDP(ctx, endpoint, diagnosticUDPLocal(src), 2000, 1, nil)
	default:
		return Observation{}, problem("stun_invalid")
	}
}

func diagnosticSource(scope string, endpoint netip.AddrPort, text string) (netip.Addr, error) {
	if text == "" {
		return netip.Addr{}, nil
	}
	addr, err := netip.ParseAddr(text)
	if err != nil || addr.String() != text || addr.Zone() != "" || addr.Is4In6() ||
		addr.Is4() != endpoint.Addr().Is4() ||
		(scope == "loopback" && !addr.IsLoopback()) || (scope != "loopback" && !addr.IsGlobalUnicast()) {
		return netip.Addr{}, problem("stun_invalid")
	}
	// The built-in loopback pair needs no interface enumeration. The kernel
	// still has to accept the bind, and loopback scope can only dial loopback.
	if scope == "loopback" && (addr == netip.AddrFrom4([4]byte{127, 0, 0, 1}) || addr == netip.IPv6Loopback()) {
		return addr, nil
	}
	all, err := net.InterfaceAddrs()
	if err != nil {
		return netip.Addr{}, problem("stun_unavailable")
	}
	for _, ap := range all {
		if prefix, err := netip.ParsePrefix(ap.String()); err == nil && prefix.Addr() == addr {
			return addr, nil
		}
	}
	return netip.Addr{}, problem("stun_invalid")
}

func diagnosticUDPLocal(src netip.Addr) *net.UDPAddr {
	if !src.IsValid() {
		return nil
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(src, 0))
}
