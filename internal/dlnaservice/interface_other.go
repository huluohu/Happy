//go:build !linux

package dlnaservice

import (
	"errors"
	"net"
	"net/netip"
)

func readNetworkInterface(name string) (*net.Interface, netip.Prefix, error) {
	iface, e := net.InterfaceByName(name)
	if e != nil {
		return nil, netip.Prefix{}, e
	}
	addrs, e := iface.Addrs()
	if e != nil {
		return nil, netip.Prefix{}, e
	}
	var found netip.Prefix
	for _, a := range addrs {
		p, e := netip.ParsePrefix(a.String())
		if e == nil && p.Addr().Is4() {
			if found.IsValid() {
				return nil, netip.Prefix{}, errors.New("dlna_ambiguous_interface_address")
			}
			found = p
		}
	}
	if !found.IsValid() {
		return nil, netip.Prefix{}, errors.New("dlna_interface_address_unavailable")
	}
	return iface, found, nil
}
