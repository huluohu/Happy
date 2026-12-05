package stunwire

import (
	"context"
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
	endpoint, err := diagnosticEndpoint(scope, server)
	if err != nil || ctx == nil {
		return Observation{}, problem("stun_invalid")
	}
	switch transport {
	case "tcp":
		return probeTCP(ctx, endpoint, 2*time.Second, nil)
	case "udp":
		return probeUDP(ctx, endpoint, nil, 2000, 1, nil)
	default:
		return Observation{}, problem("stun_invalid")
	}
}
