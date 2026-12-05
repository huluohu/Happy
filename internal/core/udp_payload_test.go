package core

import (
	"bytes"
	"fmt"
	"net"
	"testing"
	"time"
)

// Catches the old 8-KiB receive buffers/limit, truncation and asymmetric reply
// handling. Sizes are literal IPv4 payload boundaries, not derived from the
// production constant. Every byte crosses both real relay sockets.
func TestUDPFullIPv4PayloadRoundTrip(t *testing.T) {
	up, seen := udpFixture(t)
	g := openTest(t)
	s := udpSpec(t, up.LocalAddr().String())
	applyForwardingSpec(t, g, s, "udp-full-payload")
	c := udpClient(t, s.Listen)
	for _, size := range []int{8193, 32768, 65507, 0, 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			data := make([]byte, size)
			for i := range data {
				data[i] = byte(i * 31)
			}
			udpEcho(t, c, data)
			select {
			case got := <-seen:
				if !bytes.Equal(got.data, data) {
					t.Fatal("target received truncated or altered datagram")
				}
			case <-time.After(time.Second):
				t.Fatal("target did not observe datagram")
			}
		})
	}
}

// A small client request must not constrain a larger target reply. The target
// socket sends the maximum independently of the request size or echo fixture.
func TestUDPFullIPv4PayloadIndependentReply(t *testing.T) {
	up, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { up.Close() })
	g := openTest(t)
	s := udpSpec(t, up.LocalAddr().String())
	applyForwardingSpec(t, g, s, "udp-full-reply")
	c := udpClient(t, s.Listen)
	c.SetDeadline(time.Now().Add(time.Second))
	if _, err = c.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	up.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 32)
	n, peer, err := up.ReadFromUDP(b)
	if err != nil || string(b[:n]) != "request" {
		t.Fatalf("request: %q %v", b[:n], err)
	}
	want := bytes.Repeat([]byte{0xA7}, 65507)
	if n, err = up.WriteToUDP(want, peer); err != nil || n != len(want) {
		t.Fatalf("target write: %d %v", n, err)
	}
	b = make([]byte, 65536)
	n, err = c.Read(b)
	if err != nil || !bytes.Equal(b[:n], want) {
		t.Fatalf("maximum reply: length %d, error %v", n, err)
	}
}
