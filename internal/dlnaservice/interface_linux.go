//go:build linux

package dlnaservice

import (
	"errors"
	"golang.org/x/sys/unix"
	"net"
	"net/netip"
)

// readNetworkInterface issues only read-only netdevice ioctls for the explicitly
// named interface. It does not enumerate LAN interfaces or alter network settings.
// Linux's primary IPv4 address is supported; aliases/secondary addresses fail closed.
func readNetworkInterface(name string) (*net.Interface, netip.Prefix, error) {
	fd, e := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if e != nil {
		return nil, netip.Prefix{}, e
	}
	defer unix.Close(fd)
	get := func(request uint) (*unix.Ifreq, error) {
		req, e := unix.NewIfreq(name)
		if e != nil {
			return nil, e
		}
		if e = unix.IoctlIfreq(fd, request, req); e != nil {
			return nil, e
		}
		return req, nil
	}
	index, e := get(unix.SIOCGIFINDEX)
	if e != nil {
		return nil, netip.Prefix{}, e
	}
	flags, e := get(unix.SIOCGIFFLAGS)
	if e != nil {
		return nil, netip.Prefix{}, e
	}
	address, e := get(unix.SIOCGIFADDR)
	if e != nil {
		return nil, netip.Prefix{}, e
	}
	mask, e := get(unix.SIOCGIFNETMASK)
	if e != nil {
		return nil, netip.Prefix{}, e
	}
	ip, e := address.Inet4Addr()
	if e != nil {
		return nil, netip.Prefix{}, e
	}
	netmask, e := mask.Inet4Addr()
	if e != nil {
		return nil, netip.Prefix{}, e
	}
	bits, width := net.IPMask(netmask).Size()
	if width != 32 {
		return nil, netip.Prefix{}, errors.New("dlna_invalid_interface_mask")
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return nil, netip.Prefix{}, errors.New("dlna_invalid_interface_address")
	}
	var f net.Flags
	v := flags.Uint16()
	if v&unix.IFF_UP != 0 {
		f |= net.FlagUp
	}
	if v&unix.IFF_LOOPBACK != 0 {
		f |= net.FlagLoopback
	}
	if v&unix.IFF_MULTICAST != 0 {
		f |= net.FlagMulticast
	}
	return &net.Interface{Name: name, Index: int(index.Uint32()), Flags: f}, netip.PrefixFrom(addr, bits), nil
}
