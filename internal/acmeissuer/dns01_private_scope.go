package acmeissuer

import (
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

type ownedPrivateDNS01Scope struct {
	directory, ca       string
	network, management netip.Prefix
}

var rfc1918Blocks = [...]netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

func canonicalPrivateNetwork(p netip.Prefix) bool {
	if !p.IsValid() || !p.Addr().Is4() || p != p.Masked() {
		return false
	}
	for _, block := range rfc1918Blocks {
		if p.Bits() >= block.Bits() && block.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

func privatePeer(raw string, network netip.Prefix) (netip.AddrPort, bool) {
	a, err := netip.ParseAddrPort(raw)
	if err != nil || a.String() != raw || a.Port() < 1024 || !network.Contains(a.Addr()) ||
		a.Addr() == network.Addr() || a.Addr() == network.Addr().Next() || !network.Contains(a.Addr().Next()) {
		return netip.AddrPort{}, false
	}
	return a, true
}

// NewPrivatePairedDNS01 constructs a renewal-only capability for a self-owned
// test CA and TXT authority on a dedicated private network. The management
// network is an independent deployment constraint, not an allowed target.
func NewPrivatePairedDNS01(p OwnedDNS01Profile, directory, ca string, network, management netip.Prefix) (*OwnedDNS01, error) {
	if !p.Pair || !canonicalPrivateNetwork(network) || network.Bits() < 24 || network.Bits() > 29 ||
		!canonicalPrivateNetwork(management) || network.Overlaps(management) {
		return nil, ErrDenied
	}
	caPeer, caOK := privatePeer(ca, network)
	dnsPeer, dnsOK := privatePeer(p.Address, network)
	u, e := url.Parse(directory)
	if !caOK || !dnsOK || caPeer.Addr() == dnsPeer.Addr() || e != nil || len(directory) > 2048 ||
		u.Scheme != "https" || !ownedTestName(u.Hostname()) || u.Port() != strconv.Itoa(int(caPeer.Port())) ||
		u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		u.RawPath != "" || u.String() != directory || !strings.HasSuffix(u.Path, "/directory") ||
		strings.Contains(u.Path, "..") || strings.Contains(u.Path, "//") {
		return nil, ErrDenied
	}
	return newOwnedDNS01(p, &ownedPrivateDNS01Scope{directory, ca, network, management})
}

func (d *OwnedDNS01) admitsPrivateIssuer(directory, address string) bool {
	return d != nil && d.private != nil && d.private.directory == directory && d.private.ca == address
}
