package core

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestTCPForwardStopCancelsOnlyOwnPendingDial(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	type launched struct {
		f       *forward
		entered <-chan context.Context
		done    <-chan struct{}
	}
	start := func(name string) launched {
		t.Helper()
		f, err := newForward(Spec{Name: name, Kind: "tcp", Listen: "127.0.0.1:0", Target: "127.0.0.1:19001"}, make(chan struct{}, 4))
		if err != nil {
			t.Fatal(err)
		}
		entered := make(chan context.Context, 1)
		f.tcpDial = func(ctx context.Context, _, _ string) (net.Conn, error) {
			entered <- ctx
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-release:
				return nil, errors.New("test released blocked dial")
			}
		}
		a, b := net.Pipe()
		done := make(chan struct{})
		go func() { defer close(done); f.pipe(a) }()
		t.Cleanup(func() {
			b.Close()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Error("pipe did not complete")
			}
			f.close()
		})
		return launched{f, entered, done}
	}
	waitDial := func(c <-chan context.Context) context.Context {
		t.Helper()
		select {
		case ctx := <-c:
			return ctx
		case <-time.After(2 * time.Second):
			t.Fatal("no outgoing dial")
			return nil
		}
	}
	a, b := start("owned-a"), start("owned-b")
	aCtx, bCtx := waitDial(a.entered), waitDial(b.entered)
	a.f.close()
	if !errors.Is(aCtx.Err(), context.Canceled) {
		t.Fatalf("stopping A did not cancel its pending dial: %v", aCtx.Err())
	}
	if bCtx.Err() != nil {
		t.Fatalf("stopping A cancelled sibling dial: %v", bCtx.Err())
	}
	b.f.close()
	if !errors.Is(bCtx.Err(), context.Canceled) {
		t.Fatalf("stopping B did not cancel its own pending dial: %v", bCtx.Err())
	}
	for _, d := range []<-chan struct{}{a.done, b.done} {
		select {
		case <-d:
		case <-time.After(2 * time.Second):
			t.Fatal("cancelled dial did not return")
		}
	}
}
