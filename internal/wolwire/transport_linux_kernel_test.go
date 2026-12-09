//go:build linux

package wolwire

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

// Keep both addresses on loopback. This deliberately invalid interface index
// is passed to the native transport, not admitted by the profile policy.
// The control send proves the same socket setup and receiver work when the
// outgoing interface exists; no real device or LAN is involved.
func TestLinuxNativeInvalidEgressNeverFallsBackToLoopback(t *testing.T) {
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	target := testTarget()
	target.Config.SourceIPv4 = "127.0.0.1"
	target.Config.DestinationIPv4 = "127.0.0.1"
	target.Config.Port = receiver.LocalAddr().(*net.UDPAddr).Port
	target.InterfaceIndex = 1<<31 - 1
	packet, err := MagicPacket(target.Config.MAC)
	if err != nil {
		t.Fatal(err)
	}
	openSender := func() *preparedSender {
		t.Helper()
		socket, err := openPlatformSocket(target, packet)
		if err != nil {
			if socket != nil {
				_ = socket.Close()
			}
			t.Fatal(err)
		}
		s := &preparedSender{ctx: context.Background(), socket: socket}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	invalid := openSender()
	unknown := SendResult{InvokedUncertain, "wol_send_unknown"}
	if got := invalid.WriteOnce(time.Now().Add(time.Second)); got != unknown {
		t.Fatalf("native send to missing interface: got %+v, want %+v", got, unknown)
	}
	if got := invalid.WriteOnce(time.Now().Add(time.Second)); got != unknown {
		t.Fatalf("repeat changed receipt: %+v", got)
	}
	if err := receiver.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 103)
	if n, _, err := receiver.ReadFromUDP(data); !errors.Is(err, os.ErrDeadlineExceeded) || n != 0 {
		t.Fatalf("missing interface fell back to loopback: %d bytes, %v", n, err)
	}

	// Linux allocates loopback index 1 when initializing the namespace.
	target.InterfaceIndex = 1
	if got := openSender().WriteOnce(time.Now().Add(time.Second)); got.Disposition != Accepted102 {
		t.Fatalf("valid interface control: %+v", got)
	}
	if err := receiver.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	n, source, err := receiver.ReadFromUDP(data)
	if err != nil || n != len(packet) || string(data[:n]) != string(packet[:]) || !source.IP.IsLoopback() {
		t.Fatalf("valid interface control: bytes=%d source=%v error=%v", n, source, err)
	}
}
