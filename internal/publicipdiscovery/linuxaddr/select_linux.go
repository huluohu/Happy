// Package linuxaddr selects from caller-supplied Linux address metadata.
// It does not open a socket, query an interface or authorize a DNS change.
package linuxaddr

import (
	"encoding/binary"
	"net/netip"

	"golang.org/x/sys/unix"
	discovery "happy.local/happy/internal/publicipdiscovery"
)

type Candidate struct {
	IfIndex uint32
	Family  discovery.Family
	Address netip.Addr
	Flags   uint32
}

// Select expects the payloads (ifaddrmsg plus attributes) of one complete,
// uninterrupted RTM_NEWADDR dump in the chosen network namespace. Transport,
// interface identity and snapshot freshness are the caller's responsibility.
// Non-temporary means eligible in this snapshot, not permanent or reachable.
func Select(index uint32, family discovery.Family, rows [][]byte) (Candidate, error) {
	af := byte(unix.AF_INET)
	width := 4
	switch family {
	case discovery.IPv4:
	case discovery.IPv6:
		af, width = unix.AF_INET6, 16
	default:
		return Candidate{}, discovery.ErrInvalid
	}
	if index == 0 || index > 1<<31-1 || len(rows) > 4096 {
		return Candidate{}, discovery.ErrInvalid
	}
	seen := make(map[netip.Addr]bool)
	var selected Candidate
	for _, row := range rows {
		if len(row) < unix.SizeofIfAddrmsg || len(row) > 4096 {
			return Candidate{}, discovery.ErrInvalid
		}
		if row[0] != af || binary.NativeEndian.Uint32(row[4:]) != index {
			continue
		}
		a, flags, current, ok := decode(row, width)
		if !ok || seen[a] {
			return Candidate{}, discovery.ErrInvalid
		}
		seen[a] = true
		if !current || row[3] != unix.RT_SCOPE_UNIVERSE || flags&(unix.IFA_F_DADFAILED|unix.IFA_F_TENTATIVE|unix.IFA_F_DEPRECATED|unix.IFA_F_OPTIMISTIC) != 0 {
			continue
		}
		// TEMPORARY and IPv4 SECONDARY share bit 0. STABLE_PRIVACY and
		// MANAGETEMPADDR do not mark the address itself as temporary.
		if family == discovery.IPv6 && flags&unix.IFA_F_TEMPORARY != 0 {
			continue
		}
		if !discovery.ValidateAddress(family, a.String()) {
			continue
		}
		if selected.Address.IsValid() {
			return Candidate{}, discovery.ErrUnavailable
		}
		selected = Candidate{IfIndex: index, Family: family, Address: a, Flags: flags}
	}
	if !selected.Address.IsValid() {
		return Candidate{}, discovery.ErrUnavailable
	}
	return selected, nil
}

// Linux UAPI linux/if_addr.h: IFA_FLAGS, even zero, replaces the header
// flags. On point-to-point links IFA_ADDRESS can be the peer, not the local IP.
func decode(row []byte, width int) (netip.Addr, uint32, bool, bool) {
	if int(row[1]) > width*8 {
		return netip.Addr{}, 0, false, false
	}
	order := binary.NativeEndian
	flags := uint32(row[2])
	current := false
	var local, address netip.Addr
	var haveFlags, haveCache bool
	for attrs := row[unix.SizeofIfAddrmsg:]; len(attrs) > 0; {
		if len(attrs) < unix.SizeofRtAttr {
			return netip.Addr{}, 0, false, false
		}
		size := int(order.Uint16(attrs))
		aligned := (size + 3) &^ 3
		kind := order.Uint16(attrs[2:])
		if size < unix.SizeofRtAttr || aligned > len(attrs) || kind&(unix.NLA_F_NESTED|unix.NLA_F_NET_BYTEORDER) != 0 {
			return netip.Addr{}, 0, false, false
		}
		value := attrs[unix.SizeofRtAttr:size]
		attrs = attrs[aligned:]
		switch kind {
		case unix.IFA_LOCAL, unix.IFA_ADDRESS:
			dest := &local
			if kind == unix.IFA_ADDRESS {
				dest = &address
			}
			if dest.IsValid() || len(value) != width {
				return netip.Addr{}, 0, false, false
			}
			*dest, _ = netip.AddrFromSlice(value)
		case unix.IFA_FLAGS:
			if haveFlags || len(value) != 4 {
				return netip.Addr{}, 0, false, false
			}
			haveFlags = true
			flags = order.Uint32(value)
		case unix.IFA_CACHEINFO:
			if haveCache || len(value) != unix.SizeofIfaCacheinfo {
				return netip.Addr{}, 0, false, false
			}
			haveCache = true
			preferred, valid := order.Uint32(value), order.Uint32(value[4:])
			if preferred > valid {
				return netip.Addr{}, 0, false, false
			}
			current = preferred > 0 && valid > 0
		case unix.IFA_TARGET_NETNSID, unix.IFA_ANYCAST, unix.IFA_MULTICAST:
			return netip.Addr{}, 0, false, false
		}
	}
	// A complete Linux IPv4 address record needs IFA_LOCAL: ADDRESS
	// alone might be the peer. For ordinary IPv6, ADDRESS is local when
	// there is no separate LOCAL. Neither family can infer a lifetime.
	if !local.IsValid() && row[0] == unix.AF_INET6 {
		local = address
	}
	return local, flags, current, haveCache && local.IsValid()
}
