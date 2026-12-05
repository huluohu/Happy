package dlnaservice

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sort"
	"time"
)

// NetworkScope identifies one owner-approved interface/address and optional SSDP
// multicast group. Name, index and the host-address/prefix must all still match.
// InterfaceAddress retains the host IP (e.g. 192.168.1.20/24), not the masked net.
type NetworkScope struct {
	InterfaceName    string
	InterfaceIndex   int
	InterfaceAddress netip.Prefix
	MulticastGroup   netip.AddrPort
}

var ssdpGroup = netip.MustParseAddrPort("239.255.255.250:1900")

func normalizeConfig(c Config) (Config, error) {
	var e error
	c.Limits, e = limits(c.Limits)
	if e != nil {
		return c, e
	}
	c.AllowedClients = append([]netip.Prefix(nil), c.AllowedClients...)
	c.EventTargets = append([]netip.AddrPort(nil), c.EventTargets...)
	if c.Network != nil {
		x := *c.Network
		c.Network = &x
	}
	if c.SSDP != nil {
		x := *c.SSDP
		x.NotifyTargets = append([]netip.AddrPort(nil), x.NotifyTargets...)
		c.SSDP = &x
		if x.MaxAge == 0 {
			c.SSDP.MaxAge = 30 * time.Minute
		}
		if c.SSDP.MulticastTTL == 0 {
			c.SSDP.MulticastTTL = 2
		}
		if c.SSDP.MulticastTTL < 1 || c.SSDP.MulticastTTL > 2 {
			return c, errors.New("dlna_invalid_multicast_ttl")
		}
		if c.SSDP.MaxAge < 2*time.Second || c.SSDP.MaxAge > 24*time.Hour || len(x.NotifyTargets) > 8 {
			return c, errors.New("dlna_invalid_ssdp_bounds")
		}
	}
	if len(c.EventTargets) > 16 || len(c.AllowedClients) > 8 {
		return c, errors.New("dlna_network_budget")
	}
	if c.Network != nil {
		return c, validateNetworkIntent(c)
	}
	if c.HTTPListen == "" {
		c.HTTPListen = "127.0.0.1:0"
	}
	if _, e = loopbackAddress(c.HTTPListen); e != nil {
		return c, e
	}
	if len(c.AllowedClients) == 0 {
		c.AllowedClients = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	}
	for _, p := range c.AllowedClients {
		if !p.IsValid() || !p.Addr().Is4() || p.Bits() < 8 || !p.Addr().IsLoopback() || p != p.Masked() {
			return c, errors.New("dlna_invalid_clients")
		}
	}
	for _, a := range c.EventTargets {
		if !a.IsValid() || !a.Addr().Is4() || !a.Addr().IsLoopback() || a.Port() == 0 {
			return c, errors.New("dlna_invalid_event_target")
		}
	}
	if c.SSDP != nil {
		if c.SSDP.Listen == "" {
			c.SSDP.Listen = "127.0.0.1:0"
		}
		if _, e = loopbackAddress(c.SSDP.Listen); e != nil {
			return c, e
		}
		if c.SSDP.Multicast {
			return c, errors.New("dlna_network_approval_required")
		}
		for _, a := range c.SSDP.NotifyTargets {
			if !a.IsValid() || !a.Addr().Is4() || !a.Addr().IsLoopback() || a.Port() == 0 {
				return c, errors.New("dlna_invalid_ssdp_target")
			}
		}
	}
	return c, nil
}
func scopeHost(a netip.Addr, p netip.Prefix) bool {
	if !a.Is4() || !p.Contains(a) || (!a.IsPrivate() && !a.IsLoopback()) || a.IsUnspecified() {
		return false
	}
	if p.Bits() < 31 {
		netAddr := p.Masked().Addr().As4()
		host := a.As4()
		bits := uint32(1)<<(32-p.Bits()) - 1
		n := uint32(netAddr[0])<<24 | uint32(netAddr[1])<<16 | uint32(netAddr[2])<<8 | uint32(netAddr[3])
		h := uint32(host[0])<<24 | uint32(host[1])<<16 | uint32(host[2])<<8 | uint32(host[3])
		if h == n || h == n|bits {
			return false
		}
	}
	return true
}
func withinClients(c Config, a netip.Addr) bool {
	for _, p := range c.AllowedClients {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
func validateNetworkIntent(c Config) error {
	n := c.Network
	if n == nil || !textOK(n.InterfaceName, 128) || n.InterfaceIndex < 1 || !n.InterfaceAddress.IsValid() || !privateInterfacePrefix(n.InterfaceAddress) || !scopeHost(n.InterfaceAddress.Addr(), n.InterfaceAddress) || len(c.AllowedClients) == 0 {
		return errors.New("dlna_invalid_network_scope")
	}
	endpoint, e := netip.ParseAddrPort(c.HTTPListen)
	if e != nil || endpoint.Addr() != n.InterfaceAddress.Addr() || endpoint.Port() < 1024 || c.AdvertiseURL != "http://"+endpoint.String() {
		return errors.New("dlna_invalid_network_listener")
	}
	seen := map[netip.Prefix]bool{}
	for _, p := range c.AllowedClients {
		if !p.IsValid() || !p.Addr().Is4() || p != p.Masked() || p.Bits() < n.InterfaceAddress.Bits() || !n.InterfaceAddress.Masked().Contains(p.Addr()) || (!p.Addr().IsPrivate() && !p.Addr().IsLoopback()) || seen[p] {
			return errors.New("dlna_invalid_clients")
		}
		seen[p] = true
	}
	for _, a := range c.EventTargets {
		if !a.IsValid() || a.Port() == 0 || !scopeHost(a.Addr(), n.InterfaceAddress) || !withinClients(c, a.Addr()) {
			return errors.New("dlna_invalid_event_target")
		}
	}
	multicast := c.SSDP != nil && c.SSDP.Multicast
	if n.MulticastGroup.IsValid() && !multicast || multicast && n.MulticastGroup != ssdpGroup {
		return errors.New("dlna_invalid_multicast_scope")
	}
	if c.SSDP != nil {
		udp, e := netip.ParseAddrPort(c.SSDP.Listen)
		if e != nil || udp.Addr() != n.InterfaceAddress.Addr() || udp.Port() < 1024 || multicast && udp.Port() != 1900 {
			return errors.New("dlna_invalid_ssdp_listener")
		}
		groupIncluded := false
		for _, a := range c.SSDP.NotifyTargets {
			if multicast && a == ssdpGroup {
				groupIncluded = true
				continue
			}
			if !a.IsValid() || a.Port() == 0 || !scopeHost(a.Addr(), n.InterfaceAddress) || !withinClients(c, a.Addr()) {
				return errors.New("dlna_invalid_ssdp_target")
			}
		}
		if multicast && !groupIncluded {
			return errors.New("dlna_multicast_notification_approval_required")
		}
	}
	return nil
}

// NetworkDigest binds exact network policy, immutable share, device and budgets.
// It performs no socket operations or network traffic. The owner's management
// approval must bind this fingerprint; setting it automatically is not approval.
func NetworkDigest(input Config) (string, error) {
	c, e := normalizeConfig(input)
	if e != nil {
		return "", e
	}
	if c.Network == nil {
		return "", errors.New("dlna_network_scope_required")
	}
	sort.Slice(c.AllowedClients, func(i, j int) bool { return c.AllowedClients[i].String() < c.AllowedClients[j].String() })
	sort.Slice(c.EventTargets, func(i, j int) bool { return c.EventTargets[i].String() < c.EventTargets[j].String() })
	if c.SSDP != nil {
		sort.Slice(c.SSDP.NotifyTargets, func(i, j int) bool { return c.SSDP.NotifyTargets[i].String() < c.SSDP.NotifyTargets[j].String() })
	}
	c.ApprovedNetworkDigest = ""
	b, e := json.Marshal(c)
	if e != nil {
		return "", e
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// ValidateNetwork observes only local interface identity; no packets are sent.
func ValidateNetwork(c Config) error {
	normalized, e := normalizeConfig(c)
	if e != nil {
		return e
	}
	if normalized.Network == nil {
		return nil
	}
	_, e = networkInterface(normalized.Network, normalized.SSDP != nil && normalized.SSDP.Multicast)
	return e
}
func networkInterface(n *NetworkScope, multicast bool) (*net.Interface, error) {
	if n == nil {
		return nil, nil
	}
	iface, prefix, e := readNetworkInterface(n.InterfaceName)
	if e != nil || iface.Index != n.InterfaceIndex || iface.Flags&net.FlagUp == 0 || multicast && iface.Flags&net.FlagMulticast == 0 || prefix != n.InterfaceAddress {
		return nil, errors.New("dlna_interface_changed")
	}
	return iface, nil
}

func (s *Service) networkOK() bool {
	if s.cfg.Network == nil {
		return true
	}
	_, e := networkInterface(s.cfg.Network, s.cfg.SSDP != nil && s.cfg.SSDP.Multicast)
	if e != nil {
		s.cancel()
		return false
	}
	return true
}
func (s *Service) watchNetwork() {
	defer s.workers.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			if !s.networkOK() {
				return
			}
		}
	}
}
func (s *Service) dialEvent(ctx context.Context, network, address string) (net.Conn, error) {
	if !s.networkOK() {
		return nil, errors.New("dlna_interface_changed")
	}
	a, e := netip.ParseAddrPort(address)
	if e != nil {
		return nil, errors.New("dlna_callback_not_approved")
	}
	approved := false
	for _, target := range s.cfg.EventTargets {
		if a == target {
			approved = true
			break
		}
	}
	if !approved {
		return nil, errors.New("dlna_callback_not_approved")
	}
	d := net.Dialer{Timeout: time.Second}
	if s.cfg.Network != nil {
		d.LocalAddr = &net.TCPAddr{IP: net.IP(s.cfg.Network.InterfaceAddress.Addr().AsSlice())}
	}
	return d.DialContext(ctx, "tcp4", address)
}

func privateInterfacePrefix(p netip.Prefix) bool {
	if !p.IsValid() || !p.Addr().Is4() {
		return false
	}
	for _, raw := range []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		b := netip.MustParsePrefix(raw)
		if p.Bits() >= b.Bits() && b.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// ResolveConfig returns a defensive copy with all effective bounds visible for an approval review.
func ResolveConfig(c Config) (Config, error) {
	if !uuidPattern.MatchString(c.DeviceID) || !textOK(c.FriendlyName, 128) {
		return c, errors.New("dlna_invalid_device")
	}
	return normalizeConfig(c)
}
