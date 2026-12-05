package dlnaservice

import (
	"errors"
	"golang.org/x/net/ipv4"
	"net"
	"net/netip"
	"time"
)

// prepareSSDP opens only the exact approved unicast IP and, when explicitly
// approved, the standard multicast-group address. No wildcard listener is used.
func (s *Service) prepareSSDP() (err error) {
	addr, e := net.ResolveUDPAddr("udp4", s.cfg.SSDP.Listen)
	if e != nil {
		return e
	}
	s.udp, e = listenSSDPUnicast(addr, s.cfg.SSDP.Multicast)
	if e != nil {
		return e
	}
	defer func() {
		if err != nil {
			if s.groupUDP != nil {
				s.groupUDP.Close()
			}
			s.udp.Close()
		}
	}()
	s.ssdpAddress = s.udp.LocalAddr().String()
	s.ssdpPending = make(chan struct{}, 16)
	if s.cfg.Network == nil {
		return nil
	}
	iface, e := networkInterface(s.cfg.Network, s.cfg.SSDP.Multicast)
	if e != nil {
		return e
	}
	s.packetUDP = ipv4.NewPacketConn(s.udp)
	if e = s.packetUDP.SetControlMessage(ipv4.FlagDst|ipv4.FlagInterface, true); e != nil {
		return e
	}
	if !s.cfg.SSDP.Multicast {
		return nil
	}
	if e = s.packetUDP.SetMulticastInterface(iface); e != nil {
		return e
	}
	if e = s.packetUDP.SetMulticastTTL(s.cfg.SSDP.MulticastTTL); e != nil {
		return e
	}
	if e = s.packetUDP.SetMulticastLoopback(false); e != nil {
		return e
	}
	group := net.UDPAddrFromAddrPort(s.cfg.Network.MulticastGroup)
	s.groupUDP, e = listenSSDPMulticast(group)
	if e != nil {
		return e
	}
	s.packetGroup = ipv4.NewPacketConn(s.groupUDP)
	if e = s.packetGroup.SetControlMessage(ipv4.FlagDst|ipv4.FlagInterface, true); e != nil {
		return e
	}
	if e = s.packetGroup.JoinGroup(iface, group); e != nil {
		return e
	}
	return nil
}
func (s *Service) validSSDPIngress(cm *ipv4.ControlMessage, group bool) bool {
	if s.cfg.Network == nil {
		return !group
	}
	if cm == nil || cm.IfIndex != s.cfg.Network.InterfaceIndex {
		return false
	}
	a, ok := netip.AddrFromSlice(cm.Dst)
	if !ok {
		return false
	}
	expected := s.cfg.Network.InterfaceAddress.Addr()
	if group {
		expected = s.cfg.Network.MulticastGroup.Addr()
	}
	return a.Unmap() == expected
}
func (s *Service) receiveSSDP(conn *net.UDPConn, packet *ipv4.PacketConn, group bool, b []byte) (int, netip.AddrPort, error) {
	if packet == nil {
		n, from, e := conn.ReadFromUDPAddrPort(b)
		return n, from, e
	}
	n, cm, from, e := packet.ReadFrom(b)
	if e != nil {
		return n, netip.AddrPort{}, e
	}
	udp, ok := from.(*net.UDPAddr)
	if !ok || !s.validSSDPIngress(cm, group) {
		return 0, netip.AddrPort{}, nil
	}
	return n, udp.AddrPort(), nil
}
func (s *Service) writeSSDP(b []byte, target netip.AddrPort) error {
	if !s.networkOK() {
		return errors.New("dlna_interface_changed")
	}
	_ = s.udp.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	if s.cfg.Network == nil {
		_, e := s.udp.WriteToUDPAddrPort(b, target)
		return e
	}
	n := s.cfg.Network
	if target != n.MulticastGroup || !s.cfg.SSDP.Multicast {
		if !scopeHost(target.Addr(), n.InterfaceAddress) || !s.allowed(target.Addr()) || target.Port() == 0 {
			return errors.New("dlna_ssdp_target_not_approved")
		}
	}
	_, e := s.packetUDP.WriteTo(b, &ipv4.ControlMessage{IfIndex: n.InterfaceIndex, Src: net.IP(n.InterfaceAddress.Addr().AsSlice())}, net.UDPAddrFromAddrPort(target))
	return e
}
func (s *Service) admitSSDP() bool {
	s.ssdpBudgetMu.Lock()
	defer s.ssdpBudgetMu.Unlock()
	now := time.Now()
	if now.Sub(s.ssdpWindow) >= time.Second {
		s.ssdpWindow = now
		s.ssdpRequests = 0
	}
	if s.ssdpRequests >= 20 {
		return false
	}
	s.ssdpRequests++
	return true
}
