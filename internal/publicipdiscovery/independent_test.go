package publicipdiscovery

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
)

func TestIndependentDuplicateContentEncodingRejected(t *testing.T) {
	var calls atomic.Int32
	c, _ := owned(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Add("Content-Encoding", "identity")
		w.Header().Add("Content-Encoding", "gzip")
		io.WriteString(w, `{"ip":"8.8.8.8"}`)
	})
	o, e := c.Read(context.Background(), IPv4)
	if e != ErrUnavailable || o != (Observation{}) || calls.Load() != 1 {
		t.Fatalf("ambiguous encoding accepted: result=%v err=%v calls=%d", o, e, calls.Load())
	}
}
func TestIndependentResolverCancellationStopsDial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dials := 0
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		cancel()
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	dial := func(context.Context, string, string) (net.Conn, error) { dials++; return nil, ErrUnavailable }
	conn, e := dialFixedWith(ctx, "tcp", "api.ipify.org:443", lookup, dial)
	if conn != nil || e != ErrUnavailable || dials != 0 {
		t.Fatalf("late resolver invoked dial after cancellation: %d", dials)
	}
}
func TestIndependentLateDialCannotReturnLiveConnection(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	dial := func(context.Context, string, string) (net.Conn, error) { cancel(); return a, nil }
	conn, e := dialFixedWith(ctx, "tcp", "api.ipify.org:443", lookup, dial)
	if conn != nil || e != ErrUnavailable {
		t.Fatal("late dial result published despite cancelled request")
	}
}
