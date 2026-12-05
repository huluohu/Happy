package wolwire

import (
	"encoding/binary"
	"net/netip"
	"sort"
	"unicode"
	"unicode/utf8"
)

type Config struct {
	MAC             string
	InterfaceName   string
	SourceIPv4      string
	SubnetCIDR      string
	Mode            string
	DestinationIPv4 string
	Port            int
}
type Target struct {
	Config         Config
	InterfaceIndex int
	PayloadBytes   int
	Datagrams      int
}
type Policy struct {
	ManagementNetwork     netip.Prefix
	ManagementPort        int
	PrivateNetworkBlocked bool
}
type InterfaceCandidate struct {
	Index        int
	Name         string
	SourceIPv4   string
	SubnetCIDR   string
	CanUnicast   bool
	CanBroadcast bool
}

var privatePrefixes = [...]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}

func ipv4(raw string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(raw)
	return a, err == nil && a.Is4() && a.String() == raw
}
func ipv4Prefix(raw string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(raw)
	return p, err == nil && p.Addr().Is4() && p == p.Masked() && p.String() == raw
}
func privatePrefix(p netip.Prefix) bool {
	if !p.IsValid() || !p.Addr().Is4() || p != p.Masked() {
		return false
	}
	for _, r := range privatePrefixes {
		if p.Bits() >= r.Bits() && r.Contains(p.Addr()) {
			return true
		}
	}
	return false
}
func validName(name string) bool {
	if len(name) < 1 || len(name) > 63 || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func lastAddress(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	binary.BigEndian.PutUint32(b[:], binary.BigEndian.Uint32(b[:])|uint32((uint64(1)<<uint(32-p.Bits()))-1))
	return netip.AddrFrom4(b)
}
func usable(a netip.Addr, p netip.Prefix) bool {
	return p.Contains(a) && (p.Bits() > 30 || (a != p.Addr() && a != lastAddress(p)))
}
func validPolicy(p Policy) bool {
	return !p.PrivateNetworkBlocked && p.ManagementPort >= 1 && p.ManagementPort <= 65535 && (p.ManagementNetwork == (netip.Prefix{}) || privatePrefix(p.ManagementNetwork))
}
func managementOverlap(prefix netip.Prefix, p Policy) bool {
	return p.ManagementNetwork.IsValid() && prefix.Overlaps(p.ManagementNetwork)
}

// NormalizeConfig changes MAC spelling only. It does no I/O and permits stale
// interface assignments so saving a profile does not require network access.
func NormalizeConfig(config Config) (Config, error) {
	mac, ok := canonicalMAC(config.MAC)
	if !ok || !validName(config.InterfaceName) || (config.Port != 7 && config.Port != 9) {
		return Config{}, errInvalid
	}
	source, sok := ipv4(config.SourceIPv4)
	destination, dok := ipv4(config.DestinationIPv4)
	prefix, pok := ipv4Prefix(config.SubnetCIDR)
	if !sok || !dok || !pok || !privatePrefix(prefix) || !usable(source, prefix) || !prefix.Contains(destination) {
		return Config{}, errInvalid
	}
	switch config.Mode {
	case "unicast":
		if destination == source || !usable(destination, prefix) {
			return Config{}, errInvalid
		}
	case "directed-broadcast":
		if prefix.Bits() > 30 || destination != lastAddress(prefix) {
			return Config{}, errInvalid
		}
	default:
		return Config{}, errInvalid
	}
	config.MAC = mac
	return config, nil
}

func validTargetShape(target Target) bool {
	normalized, err := NormalizeConfig(target.Config)
	return err == nil && normalized == target.Config && target.InterfaceIndex >= 1 && int64(target.InterfaceIndex) <= 2147483647 && target.PayloadBytes == 102 && target.Datagrams == 1
}

func candidate(row InterfaceAddress, local []netip.Addr, policy Policy) InterfaceCandidate {
	result := InterfaceCandidate{Index: row.Index, Name: row.Name, SourceIPv4: row.SourceIPv4, SubnetCIDR: row.SubnetCIDR}
	prefix, _ := ipv4Prefix(row.SubnetCIDR)
	source, _ := ipv4(row.SourceIPv4)
	if !row.Up || row.Loopback || row.PointToPoint || !privatePrefix(prefix) || !usable(source, prefix) || managementOverlap(prefix, policy) {
		return result
	}
	// Count usable addresses and subtract the complete unique alias set. Never
	// enumerate the subnet, which can contain 2^24 addresses.
	total := uint64(1) << uint(32-prefix.Bits())
	if prefix.Bits() <= 30 {
		total -= 2
	}
	for _, alias := range local {
		if usable(alias, prefix) {
			total--
		}
	}
	result.CanUnicast = total > 0
	result.CanBroadcast = row.Broadcast && prefix.Bits() <= 30
	return result
}

// EligibleInterfaces validates the complete inventory before returning fresh,
// deterministic rows. An unsuitable but well-formed inventory succeeds empty.
func EligibleInterfaces(inventory InterfaceInventory, policy Policy) ([]InterfaceCandidate, error) {
	if !validPolicy(policy) {
		return nil, errNetworkBlocked
	}
	local, err := validateInventory(inventory)
	if err != nil {
		return nil, err
	}
	result := make([]InterfaceCandidate, 0)
	for _, row := range inventory.Addresses {
		c := candidate(row, local, policy)
		if c.CanUnicast || c.CanBroadcast {
			result = append(result, c)
			if len(result) > 64 {
				return nil, errInterfaceLimit
			}
		}
	}
	sort.Slice(result, func(i, j int) bool {
		a, b := result[i], result[j]
		if a.Index != b.Index {
			return a.Index < b.Index
		}
		aa, _ := ipv4(a.SourceIPv4)
		bb, _ := ipv4(b.SourceIPv4)
		if aa != bb {
			return aa.Less(bb)
		}
		ap, _ := ipv4Prefix(a.SubnetCIDR)
		bp, _ := ipv4Prefix(b.SubnetCIDR)
		if ap.Bits() != bp.Bits() {
			return ap.Bits() < bp.Bits()
		}
		return a.Name < b.Name
	})
	return result, nil
}

// ValidateTarget reuses inventory and mode policy without selecting a fallback,
// normalizing the approved target, or granting permission to invoke a write.
func ValidateTarget(target Target, inventory InterfaceInventory, policy Policy) error {
	if !validTargetShape(target) {
		return errInvalid
	}
	if !validPolicy(policy) {
		return errNetworkBlocked
	}
	local, err := validateInventory(inventory)
	if err != nil {
		return err
	}
	// Apply the response cap as well as collection caps to the shared policy.
	if _, err = EligibleInterfaces(inventory, policy); err != nil {
		return err
	}
	prefix, _ := ipv4Prefix(target.Config.SubnetCIDR)
	if managementOverlap(prefix, policy) || target.Config.Port == policy.ManagementPort {
		return errNetworkBlocked
	}
	destination, _ := ipv4(target.Config.DestinationIPv4)
	for _, alias := range local {
		if alias == destination {
			return errInterfaceChanged
		}
	}
	for _, row := range inventory.Addresses {
		if row.Index != target.InterfaceIndex || row.Name != target.Config.InterfaceName || row.SourceIPv4 != target.Config.SourceIPv4 || row.SubnetCIDR != target.Config.SubnetCIDR {
			continue
		}
		c := candidate(row, local, policy)
		if target.Config.Mode == "unicast" && c.CanUnicast || target.Config.Mode == "directed-broadcast" && c.CanBroadcast {
			return nil
		}
	}
	return errInterfaceChanged
}
