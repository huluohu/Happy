//go:build linux

package dlnaservice

import (
	"net"
	"testing"
)

func TestLinuxExactSSDPUnicastAndMulticastShareOnePort(t *testing.T) {
	unicast, err := listenSSDPUnicast(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer unicast.Close()
	ua := unicast.LocalAddr().(*net.UDPAddr)
	if !ua.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("unexpected unicast bind %v", ua)
	}
	groupIP := net.IPv4(239, 255, 255, 250)
	group, err := listenSSDPMulticast(&net.UDPAddr{IP: groupIP, Port: ua.Port})
	if err != nil {
		t.Fatal(err)
	}
	defer group.Close()
	ga := group.LocalAddr().(*net.UDPAddr)
	if !ga.IP.Equal(groupIP) || ga.Port != ua.Port {
		t.Fatalf("unexpected group bind %v", ga)
	}
}

func TestLinuxSSDPUnicastOnlyDoesNotSharePort(t *testing.T) {
	unicast, err := listenSSDPUnicast(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer unicast.Close()
	ua := unicast.LocalAddr().(*net.UDPAddr)
	other, err := listenSSDPUnicast(ua, false)
	if err == nil {
		other.Close()
		t.Fatal("unicast-only listener must remain exclusive")
	}
}

func TestLinuxSSDPSharedBindRefusesWildcardAndSwappedScope(t *testing.T) {
	for _, tc := range []struct {
		addr      net.IP
		multicast bool
	}{
		{net.IPv4zero, false}, {net.IPv4zero, true},
		{net.IPv4(239, 255, 255, 250), false}, {net.IPv4(127, 0, 0, 1), true},
	} {
		c, err := listenSSDPReuseExact(&net.UDPAddr{IP: tc.addr}, tc.multicast)
		if err == nil {
			c.Close()
			t.Fatalf("admitted wrong bind %v multicast=%t", tc.addr, tc.multicast)
		}
	}
}
