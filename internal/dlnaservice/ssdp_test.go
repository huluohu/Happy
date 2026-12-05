package dlnaservice

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func receiveUDP(t *testing.T, c *net.UDPConn, timeout time.Duration) string {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(timeout))
	b := make([]byte, 8192)
	n, _, e := c.ReadFromUDP(b)
	if e != nil {
		t.Fatal(e)
	}
	return string(b[:n])
}
func TestOwnedLoopbackSSDPDiscoveryAdvertisementsAndByebye(t *testing.T) {
	target, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if e != nil {
		t.Fatal(e)
	}
	defer target.Close()
	s, _ := startFixture(t, func(c *Config) {
		c.SSDP = &SSDPConfig{Listen: "127.0.0.1:0", NotifyTargets: []netip.AddrPort{target.LocalAddr().(*net.UDPAddr).AddrPort()}, MaxAge: 4 * time.Second}
	})
	seen := map[string]bool{}
	for i := 0; i < 5; i++ {
		packet := receiveUDP(t, target, time.Second)
		if !strings.Contains(packet, "NTS: ssdp:alive\r\n") || !strings.Contains(packet, "LOCATION: "+s.Address()+"/description.xml\r\n") {
			t.Fatal(packet)
		}
		seen[packet] = true
	}
	if len(seen) != 5 {
		t.Fatal("missing advertised device/services")
	}
	client, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	addr, e := net.ResolveUDPAddr("udp4", s.SSDPAddress())
	if e != nil {
		t.Fatal(e)
	}
	_, e = client.WriteToUDP([]byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"), addr)
	if e != nil {
		t.Fatal(e)
	}
	types := map[string]bool{}
	for i := 0; i < 5; i++ {
		packet := receiveUDP(t, client, 2*time.Second)
		resp, e := http.ReadResponse(bufio.NewReader(strings.NewReader(packet)), nil)
		if e != nil {
			t.Fatal(e)
		}
		if resp.StatusCode != 200 || resp.Header.Get("Location") != s.Address()+"/description.xml" || resp.Header.Get("Ext") != "" || resp.Header.Get("USN") == "" {
			t.Fatal(packet)
		}
		types[resp.Header.Get("ST")] = true
	}
	if len(types) != 5 {
		t.Fatalf("discover types %v", types)
	}
	httpAddr := strings.TrimPrefix(s.Address(), "http://")
	udpAddr := s.SSDPAddress()
	ctx, c := context.WithTimeout(context.Background(), time.Second)
	defer c()
	if e = s.Close(ctx); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 5; i++ {
		packet := receiveUDP(t, target, time.Second)
		if !strings.Contains(packet, "NTS: ssdp:byebye\r\n") || strings.Contains(packet, "LOCATION:") {
			t.Fatal(packet)
		}
	}
	tcp, e := net.Listen("tcp4", httpAddr)
	if e != nil {
		t.Fatalf("HTTP socket not released: %v", e)
	}
	tcp.Close()
	u, e := net.ListenPacket("udp4", udpAddr)
	if e != nil {
		t.Fatalf("SSDP socket not released: %v", e)
	}
	u.Close()
}
func TestSSDPRejectsMalformedUnapprovedAndOversizedQueries(t *testing.T) {
	s, _ := startFixture(t, func(c *Config) { c.SSDP = &SSDPConfig{Listen: "127.0.0.1:0"} })
	client, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	addr, e := net.ResolveUDPAddr("udp4", s.SSDPAddress())
	if e != nil || s.SSDPAddress() == "" {
		t.Fatalf("SSDP listener %q %v", s.SSDPAddress(), e)
	}
	for _, packet := range []string{"GET / HTTP/1.1\r\n\r\n", fmt.Sprintf("M-SEARCH * HTTP/1.1\r\nHOST: %s\r\nMAN: \"ssdp:discover\"\r\nMX: 0\r\nST: ssdp:all\r\n\r\n", addr), "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\nST: " + mediaServer + "\r\n\r\n", strings.Repeat("x", 4000)} {
		client.WriteToUDP([]byte(packet), addr)
	}
	client.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	b := make([]byte, 8192)
	if _, _, e = client.ReadFromUDP(b); e == nil {
		t.Fatal("invalid SSDP query responded")
	}
	no, _ := startFixture(t, nil)
	if no.SSDPAddress() != "" {
		t.Fatal("SSDP opt out ignored")
	}
}
