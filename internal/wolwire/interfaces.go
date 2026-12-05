package wolwire

import (
	"net"
	"net/netip"
	"sort"
)

type InterfaceAddress struct {
	Index        int
	Name         string
	SourceIPv4   string
	SubnetCIDR   string
	Up           bool
	Loopback     bool
	PointToPoint bool
	Broadcast    bool
}
type InterfaceInventory struct {
	InterfaceCount int
	AddressCount   int
	Addresses      []InterfaceAddress
	LocalIPv4      []string
}

func validateInventory(inventory InterfaceInventory) ([]netip.Addr, error) {
	if inventory.InterfaceCount > 64 || inventory.AddressCount > 256 || len(inventory.Addresses) > 256 {
		return nil, errInterfaceLimit
	}
	if inventory.InterfaceCount < 0 || inventory.AddressCount < 0 || inventory.AddressCount < len(inventory.Addresses) || inventory.InterfaceCount == 0 && inventory.AddressCount != 0 {
		return nil, errInterfaceUnavailable
	}
	indexes := map[int]InterfaceAddress{}
	names := map[string]int{}
	assignments := map[struct {
		index  int
		source string
		prefix string
	}]bool{}
	aliases := map[netip.Addr]bool{}
	for _, row := range inventory.Addresses {
		source, sok := ipv4(row.SourceIPv4)
		prefix, pok := ipv4Prefix(row.SubnetCIDR)
		if row.Index < 1 || int64(row.Index) > 2147483647 || !validName(row.Name) || !sok || !pok || !prefix.Contains(source) {
			return nil, errInterfaceUnavailable
		}
		if previous, ok := indexes[row.Index]; ok && (previous.Name != row.Name || previous.Up != row.Up || previous.Loopback != row.Loopback || previous.PointToPoint != row.PointToPoint || previous.Broadcast != row.Broadcast) {
			return nil, errInterfaceUnavailable
		}
		if index, ok := names[row.Name]; ok && index != row.Index {
			return nil, errInterfaceUnavailable
		}
		key := struct {
			index  int
			source string
			prefix string
		}{row.Index, row.SourceIPv4, row.SubnetCIDR}
		if assignments[key] {
			return nil, errInterfaceUnavailable
		}
		assignments[key] = true
		indexes[row.Index] = row
		names[row.Name] = row.Index
		aliases[source] = true
	}
	if len(indexes) > inventory.InterfaceCount || len(aliases) != len(inventory.LocalIPv4) {
		return nil, errInterfaceUnavailable
	}
	result := make([]netip.Addr, 0, len(aliases))
	for _, raw := range inventory.LocalIPv4 {
		a, ok := ipv4(raw)
		if !ok || !aliases[a] || len(result) > 0 && !result[len(result)-1].Less(a) {
			return nil, errInterfaceUnavailable
		}
		result = append(result, a)
	}
	return result, nil
}

// Enumeration is a separate operation from all pure policy and Prepare calls.
// The injectable functions are package-private and used only by owned tests.
func collectInterfaces(list func() ([]net.Interface, error), addresses func(net.Interface) ([]net.Addr, error)) (InterfaceInventory, error) {
	interfaces, err := list()
	if err != nil {
		return InterfaceInventory{}, errInterfaceUnavailable
	}
	if len(interfaces) > 64 {
		return InterfaceInventory{}, errInterfaceLimit
	}
	result := InterfaceInventory{InterfaceCount: len(interfaces), Addresses: make([]InterfaceAddress, 0), LocalIPv4: make([]string, 0)}
	aliases := map[netip.Addr]bool{}
	indexes := map[int]bool{}
	names := map[string]bool{}
	for _, iface := range interfaces {
		if iface.Index < 1 || int64(iface.Index) > 2147483647 || !validName(iface.Name) || indexes[iface.Index] || names[iface.Name] {
			return InterfaceInventory{}, errInterfaceUnavailable
		}
		indexes[iface.Index] = true
		names[iface.Name] = true
		assigned, err := addresses(iface)
		if err != nil {
			return InterfaceInventory{}, errInterfaceUnavailable
		}
		result.AddressCount += len(assigned)
		if result.AddressCount > 256 {
			return InterfaceInventory{}, errInterfaceLimit
		}
		for _, address := range assigned {
			if address == nil {
				return InterfaceInventory{}, errInterfaceUnavailable
			}
			prefix, err := netip.ParsePrefix(address.String())
			if err != nil {
				return InterfaceInventory{}, errInterfaceUnavailable
			}
			if !prefix.Addr().Is4() {
				continue
			}
			result.Addresses = append(result.Addresses, InterfaceAddress{Index: iface.Index, Name: iface.Name, SourceIPv4: prefix.Addr().String(), SubnetCIDR: prefix.Masked().String(), Up: iface.Flags&net.FlagUp != 0, Loopback: iface.Flags&net.FlagLoopback != 0, PointToPoint: iface.Flags&net.FlagPointToPoint != 0, Broadcast: iface.Flags&net.FlagBroadcast != 0})
			aliases[prefix.Addr()] = true
		}
	}
	ordered := make([]netip.Addr, 0, len(aliases))
	for a := range aliases {
		ordered = append(ordered, a)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Less(ordered[j]) })
	for _, a := range ordered {
		result.LocalIPv4 = append(result.LocalIPv4, a.String())
	}
	if _, err := validateInventory(result); err != nil {
		return InterfaceInventory{}, err
	}
	return result, nil
}
