package stunwire

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func peer(t *testing.T, network string, respond func(*net.UDPConn, []byte, *net.UDPAddr)) string {
	t.Helper()
	host := "127.0.0.1:0"
	if network == "udp6" {
		host = "[::1]:0"
	}
	address, _ := net.ResolveUDPAddr(network, host)
	c, e := net.ListenUDP(network, address)
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		b := make([]byte, MaxPacket+1)
		for {
			n, from, e := c.ReadFromUDP(b)
			if e != nil {
				return
			}
			respond(c, append([]byte{}, b[:n]...), from)
		}
	}()
	t.Cleanup(func() { c.Close(); <-done })
	return c.LocalAddr().String()
}
func responseTo(t *testing.T, packet []byte, from *net.UDPAddr) []byte {
	t.Helper()
	if len(packet) != 28 || binary.BigEndian.Uint16(packet[:2]) != 1 || binary.BigEndian.Uint16(packet[2:4]) != 8 || binary.BigEndian.Uint32(packet[4:8]) != 0x2112a442 {
		t.Error("not a real Binding request")
	}
	var id [12]byte
	copy(id[:], packet[8:20])
	observed := from.AddrPort()
	observed = netip.AddrPortFrom(observed.Addr().Unmap(), observed.Port())
	return makeResponse(id, observed, true)
}
func TestBindingActualLoopbackIPv4IPv6AndNoDNS(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			server := peer(t, network, func(c *net.UDPConn, b []byte, from *net.UDPAddr) { c.WriteToUDP(responseTo(t, b, from), from) })
			r, e := Probe(context.Background(), Config{Server: server, TimeoutMS: 1000, Attempts: 2}, nil)
			if e != nil || !r.Mapped.Addr().IsLoopback() || r.Mapped.Port() == 0 || r.Attempts != 1 || !r.Fingerprint {
				t.Fatal(r, e)
			}
		})
	}
	for _, server := range []string{"stun.example.invalid:3478", "198.51.100.7:3478", "[2001:db8::1]:3478", "0.0.0.0:3478", "127.0.0.2:3478", "127.0.0.1:80", "127.0.0.1:03478"} {
		if _, e := Probe(context.Background(), Config{Server: server, TimeoutMS: 1000, Attempts: 1}, nil); e == nil {
			t.Fatal("unsafe endpoint accepted", server)
		}
	}
}
func TestBindingActualLossRetriesReuseTransaction(t *testing.T) {
	var count atomic.Int32
	var first [12]byte
	server := peer(t, "udp4", func(c *net.UDPConn, b []byte, from *net.UDPAddr) {
		n := count.Add(1)
		if n == 1 {
			copy(first[:], b[8:20])
			return
		}
		if string(first[:]) != string(b[8:20]) {
			t.Error("retransmission changed transaction")
		}
		c.WriteToUDP(responseTo(t, b, from), from)
	})
	r, e := Probe(context.Background(), Config{Server: server, TimeoutMS: 2000, Attempts: 3}, nil)
	if e != nil || r.Attempts != 2 || count.Load() != 2 {
		t.Fatal(r, e, count.Load())
	}
}
func TestBindingWrongTransactionTimeoutCancelAndGuard(t *testing.T) {
	server := peer(t, "udp4", func(c *net.UDPConn, b []byte, from *net.UDPAddr) {
		r := responseTo(t, b, from)
		r[8] ^= 1
		c.WriteToUDP(r, from)
	})
	if _, e := Probe(context.Background(), Config{Server: server, TimeoutMS: 500, Attempts: 1}, nil); e == nil || e.Error() != "stun_timeout" {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := Probe(ctx, Config{Server: server, TimeoutMS: 1000, Attempts: 2}, nil); e == nil || e.Error() != "stun_cancelled" {
		t.Fatal(e)
	}
	var sent atomic.Int32
	server = peer(t, "udp4", func(_ *net.UDPConn, _ []byte, _ *net.UDPAddr) { sent.Add(1) })
	_, e := Probe(context.Background(), Config{Server: server, TimeoutMS: 500, Attempts: 1}, func(func() error) error { return context.Canceled })
	if e == nil || sent.Load() != 0 {
		t.Fatal("guard allowed packet", e, sent.Load())
	}
	_ = netip.AddrPort{}
}

func TestBindingIgnoresCorrectTransactionFromDifferentSource(t *testing.T) {
	server := peer(t, "udp4", func(c *net.UDPConn, b []byte, from *net.UDPAddr) {
		foreign, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Error(e)
			return
		}
		defer foreign.Close()
		foreign.WriteToUDP(responseTo(t, b, from), from)
	})
	if _, e := Probe(context.Background(), Config{Server: server, TimeoutMS: 500, Attempts: 1}, nil); e == nil || e.Error() != "stun_timeout" {
		t.Fatal("accepted foreign source", e)
	}
}

func TestBindingRetryGuardPreservesWrappedCancellation(t *testing.T) {
	gotDatagram := make(chan struct{}, 2)
	server := peer(t, "udp4", func(_ *net.UDPConn, _ []byte, _ *net.UDPAddr) {
		select {
		case gotDatagram <- struct{}{}:
		default:
		}
	})
	calls := 0
	result, err := Probe(t.Context(), Config{Server: server, TimeoutMS: 2000, Attempts: 2}, func(send func() error) error {
		calls++
		if calls == 1 {
			return send()
		}
		return fmt.Errorf("retry authorization cancelled: %w", context.Canceled)
	})
	if calls != 2 || result != (Observation{}) || err == nil || err.Error() != "stun_cancelled" {
		t.Fatalf("got %d guard calls, observation %v, error %v", calls, result, err)
	}
	select {
	case <-gotDatagram:
	case <-time.After(time.Second):
		t.Fatal("no initial datagram")
	}
	select {
	case <-gotDatagram:
		t.Fatal("guard denied retry but peer received it")
	case <-time.After(40 * time.Millisecond):
	}
}
