package stunwire

import (
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestDiagnosticAddressScopeDoesNotWidenManagement(t *testing.T) {
	for _, v := range []struct {
		scope, endpoint string
		want            bool
	}{
		{"public", "8.8.8.8:3478", true}, {"public", "[2606:4700::1111]:3478", true},
		{"private", "10.1.2.3:3478", true}, {"private", "[fd00::1]:3478", true},
		{"public", "10.1.2.3:3478", false}, {"private", "8.8.8.8:3478", false},
		{"public", "100.64.0.1:3478", false}, {"public", "192.0.2.1:3478", false},
		{"public", "[2001:db8::1]:3478", false}, {"public", "[3fff::1]:3478", false},
		{"public", "224.0.0.1:3478", false}, {"private", "169.254.169.254:3478", false},
		{"private", "127.0.0.1:3478", false}, {"loopback", "127.0.0.1:3478", true},
		{"loopback", "[::1]:3478", true}, {"loopback", "10.1.2.3:3478", false}, {"public", "example.invalid:3478", false},
		{"public", "8.8.8.8:03478", false}, {"public", "8.8.8.8:80", false},
		{"public", "[::ffff:8.8.8.8]:3478", false}, {"private", "[fd00::1%eth0]:3478", false},
		{"wrong", "10.1.2.3:3478", false},
	} {
		endpoint, err := diagnosticEndpoint(v.scope, v.endpoint)
		if (err == nil) != v.want {
			t.Errorf("%s %s: %s %v", v.scope, v.endpoint, endpoint, err)
		}
		if _, err := Endpoint(v.endpoint); err == nil && v.endpoint != "127.0.0.1:3478" && v.endpoint != "[::1]:3478" {
			t.Errorf("management now admits %s", v.endpoint)
		}
	}
}

func TestDiagnosticActualPrivateUDPHasOneRequest(t *testing.T) {
	addr, err := netip.ParseAddr(os.Getenv("HAPPY_STUN_OWNED_IPV4"))
	if err != nil || !addr.Is4() || !addr.IsPrivate() {
		t.Skip("owned private IPv4 not supplied")
	}
	listener, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	type evidence struct {
		mapped netip.AddrPort
		extra  bool
		err    error
	}
	done := make(chan evidence, 1)
	go func() {
		b := make([]byte, MaxPacket+1)
		_ = listener.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, from, err := listener.ReadFromUDPAddrPort(b)
		if err != nil {
			done <- evidence{err: err}
			return
		}
		wire := responseTo(t, b[:n], net.UDPAddrFromAddrPort(from))
		_, err = listener.WriteToUDPAddrPort(wire, from)
		if err != nil {
			done <- evidence{err: err}
			return
		}
		_ = listener.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		n, _, err = listener.ReadFromUDPAddrPort(b)
		done <- evidence{mapped: from, extra: n > 0 || err == nil}
	}()
	got, err := Diagnose(t.Context(), "private", "udp", listener.LocalAddr().String())
	ev := <-done
	if err != nil || ev.err != nil || ev.extra || got.Mapped != ev.mapped || got.Attempts != 1 || !got.Fingerprint {
		t.Fatal(got, err, ev)
	}
}
