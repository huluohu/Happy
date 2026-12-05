package publicipdiscovery

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestResolverFilterPinsLiteralAndDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	lookups, dials := 0, 0
	lookup := func(c context.Context, network, host string) ([]netip.Addr, error) {
		lookups++
		if c != ctx || network != "ip4" || host != "api.ipify.org" {
			t.Fatal("lookup authority/context")
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("8.8.8.8")}, nil
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	dial := func(c context.Context, network, address string) (net.Conn, error) {
		dials++
		if c != ctx || network != "tcp" || address != "8.8.8.8:443" {
			t.Fatal("nonliteral/private dial or context changed")
		}
		return a, nil
	}
	got, e := dialFixedWith(ctx, "tcp", "api.ipify.org:443", lookup, dial)
	if e != nil || got != a || lookups != 1 || dials != 1 {
		t.Fatal("verified route not selected", e, lookups, dials)
	}
}
func TestResolverNoPrivateOrForeignOrCanceledDial(t *testing.T) {
	lookups := 0
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		lookups++
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("3000::1")}, nil
	}
	dial := func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("forbidden address dialed")
		return nil, ErrUnavailable
	}
	if _, e := dialFixedWith(context.Background(), "tcp", "api.ipify.org:443", lookup, dial); e != ErrUnavailable || lookups != 1 {
		t.Fatal("private resolver not rejected")
	}
	for _, a := range []string{"localhost:443", "api.ipify.org:80", "api.ipify.org.:443", "evil.example:443"} {
		if _, e := dialFixedWith(context.Background(), "tcp", a, lookup, dial); e != ErrUnavailable || lookups != 1 {
			t.Fatal("foreign target queried DNS")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := dialFixedWith(ctx, "tcp", "api.ipify.org:443", lookup, dial); e != ErrUnavailable || lookups != 1 {
		t.Fatal("precancel queried DNS")
	}
}
func TestLateConnectionIsActuallyClosed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	dial := func(context.Context, string, string) (net.Conn, error) { cancel(); return a, nil }
	if c, e := dialFixedWith(ctx, "tcp", "api.ipify.org:443", lookup, dial); c != nil || e != ErrUnavailable {
		t.Fatal("cancelled result published")
	}
	_ = b.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	if _, e := b.Read(one[:]); e != io.EOF {
		t.Fatal("discarded connection was not closed", e)
	}
}
