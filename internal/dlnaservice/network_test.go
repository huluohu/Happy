package dlnaservice

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func loopbackScope(t *testing.T) *NetworkScope {
	t.Helper()
	for _, name := range []string{"lo", "lo0"} {
		iface, prefix, e := readNetworkInterface(name)
		if e == nil && iface.Flags&net.FlagLoopback != 0 && prefix.Addr() == netip.MustParseAddr("127.0.0.1") {
			return &NetworkScope{InterfaceName: iface.Name, InterfaceIndex: iface.Index, InterfaceAddress: prefix}
		}
	}
	t.Fatal("owned loopback interface read-only identity query unavailable")
	return nil
}

func networkFixtureConfig(t *testing.T, p *testProvider) Config {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	endpoint := l.Addr().String()
	l.Close()
	u, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	udp := u.LocalAddr().String()
	u.Close()
	digest, _ := Digest(p.snap)
	return Config{DeviceID: "12345678-1234-1234-1234-123456789abc", FriendlyName: "Owned network", HTTPListen: endpoint, AdvertiseURL: "http://" + endpoint, ApprovedShareID: p.snap.ApprovalID, ApprovedDigest: digest, AllowedClients: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, Network: loopbackScope(t), SSDP: &SSDPConfig{Listen: udp}}
}
func TestExplicitNetworkFingerprintAndOwnedLoopbackPacketInfo(t *testing.T) {
	p := fixtureProvider(t)
	c := networkFixtureConfig(t, p)
	digest, e := NetworkDigest(c)
	if e != nil {
		t.Fatal(e)
	}
	c.ApprovedNetworkDigest = digest
	s, e := Start(context.Background(), c, p)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close(context.Background())
	code, _, _ := request(t, "GET", s.Address()+"/description.xml", "", nil)
	if code != 200 {
		t.Fatal(code)
	}
	client, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	addr, _ := net.ResolveUDPAddr("udp4", s.SSDPAddress())
	_, e = client.WriteToUDP([]byte("M-SEARCH * HTTP/1.1\r\nHOST: "+s.SSDPAddress()+"\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: "+mediaServer+"\r\n\r\n"), addr)
	if e != nil {
		t.Fatal(e)
	}
	packet := receiveUDP(t, client, 2*time.Second)
	if !strings.Contains(packet, "ST: "+mediaServer+"\r\n") {
		t.Fatal(packet)
	}
	c.AllowedClients = []netip.Prefix{netip.MustParsePrefix("127.0.0.2/32")}
	if other, _ := NetworkDigest(c); other == digest {
		t.Fatal("network fingerprint missed ACL change")
	}
	if x, e := Start(context.Background(), c, p); e == nil {
		x.Close(context.Background())
		t.Fatal("changed network approval accepted")
	}
}
func TestNetworkScopeRejectsExpandedExposureBeforeSockets(t *testing.T) {
	p := fixtureProvider(t)
	for _, mutate := range []func(*Config){func(c *Config) { c.Network.InterfaceIndex++ }, func(c *Config) { c.HTTPListen = "0.0.0.0:12345" }, func(c *Config) { c.AdvertiseURL = "http://example.com:12345" }, func(c *Config) { c.AllowedClients = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")} }, func(c *Config) { c.EventTargets = []netip.AddrPort{netip.MustParseAddrPort("127.255.255.255:12345")} }, func(c *Config) {
		c.SSDP.NotifyTargets = []netip.AddrPort{netip.MustParseAddrPort("255.255.255.255:1900")}
	}, func(c *Config) {
		c.SSDP.Multicast = true
		c.Network.MulticastGroup = netip.MustParseAddrPort("224.0.0.1:1900")
	}} {
		c := networkFixtureConfig(t, p)
		mutate(&c)
		digest, e := NetworkDigest(c)
		if e != nil {
			continue
		}
		c.ApprovedNetworkDigest = digest
		if s, e := Start(context.Background(), c, p); e == nil {
			s.Close(context.Background())
			t.Fatal("expanded or stale interface scope accepted", fmt.Sprint(c))
		}
	}
}

func TestNetworkDigestRejectsInterfacePrefixThatIncludesPublicOrOtherNetworks(t *testing.T) {
	p := fixtureProvider(t)
	for _, prefix := range []string{"127.0.0.1/0", "10.0.0.1/7", "192.168.1.2/8"} {
		c := networkFixtureConfig(t, p)
		c.Network.InterfaceAddress = netip.MustParsePrefix(prefix)
		c.HTTPListen = netip.AddrPortFrom(c.Network.InterfaceAddress.Addr(), 23456).String()
		c.AdvertiseURL = "http://" + c.HTTPListen
		c.SSDP = nil
		c.AllowedClients = []netip.Prefix{netip.PrefixFrom(c.Network.InterfaceAddress.Addr(), 32)}
		if _, e := NetworkDigest(c); e == nil {
			t.Fatalf("broad interface scope accepted %s", prefix)
		}
	}
}
