package wolwire

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeSocket struct {
	writeFn func(time.Time) (int, error)
	closeFn func() error
	writes  atomic.Int32
	closes  atomic.Int32
}

func (s *fakeSocket) write(deadline time.Time) (int, error) {
	s.writes.Add(1)
	if s.writeFn != nil {
		return s.writeFn(deadline)
	}
	return 102, nil
}
func (s *fakeSocket) Close() error {
	s.closes.Add(1)
	if s.closeFn != nil {
		return s.closeFn()
	}
	return nil
}
func testAdapter(open func(Target, [102]byte) (payloadSocket, error)) systemAdapter {
	return systemAdapter{open: open, inventory: func() (InterfaceInventory, error) { panic("unexpected interface enumeration") }}
}
func prepareFake(t *testing.T, ctx context.Context, socket *fakeSocket) PreparedSender {
	t.Helper()
	a := testAdapter(func(Target, [102]byte) (payloadSocket, error) { return socket, nil })
	packet, _ := MagicPacket(testConfig().MAC)
	sender, err := a.Prepare(ctx, testTarget(), packet)
	requireCode(t, err, "")
	if sender == nil {
		t.Fatal("nil sender")
	}
	return sender
}

func TestPrepareContract(t *testing.T) {
	packet, _ := MagicPacket(testConfig().MAC)
	t.Run("invalid before socket", func(t *testing.T) {
		a := testAdapter(func(Target, [102]byte) (payloadSocket, error) {
			t.Fatal("invalid target opened socket")
			return nil, nil
		})
		for _, change := range []func(*Target, *[102]byte){func(v *Target, p *[102]byte) { p[10] ^= 1 }, func(v *Target, p *[102]byte) { v.Config.MAC = "02-AB-CD-EF-12-34" }, func(v *Target, p *[102]byte) { v.Datagrams = 2 }, func(v *Target, p *[102]byte) { v.Config.DestinationIPv4 = "8.8.8.8" }} {
			target, p := testTarget(), packet
			change(&target, &p)
			sender, err := a.Prepare(context.Background(), target, p)
			requireCode(t, err, "wol_invalid")
			if sender != nil {
				t.Fatal("sender on error")
			}
		}
	})
	t.Run("cancel and deadline before setup", func(t *testing.T) {
		for _, expired := range []bool{false, true} {
			ctx, cancel := context.WithCancel(context.Background())
			var want = "wol_cancelled"
			if expired {
				cancel()
				ctx, cancel = context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
				want = "wol_deadline"
			} else {
				cancel()
			}
			a := testAdapter(func(Target, [102]byte) (payloadSocket, error) { t.Fatal("cancelled opened socket"); return nil, nil })
			sender, err := a.Prepare(ctx, testTarget(), packet)
			cancel()
			requireCode(t, err, want)
			if sender != nil {
				t.Fatal("sender on error")
			}
		}
	})
	t.Run("closed setup errors", func(t *testing.T) {
		for _, failure := range []error{errors.New("raw OS data"), errPlatformUnsupported, errCancelled, errDeadline, errInvalid} {
			socket := &fakeSocket{}
			a := testAdapter(func(Target, [102]byte) (payloadSocket, error) { return socket, failure })
			sender, err := a.Prepare(context.Background(), testTarget(), packet)
			want := "wol_prepare_failed"
			if failure == errPlatformUnsupported {
				want = "wol_platform_unsupported"
			}
			requireCode(t, err, want)
			if sender != nil || socket.writes.Load() != 0 || socket.closes.Load() != 1 {
				t.Fatalf("partial resource: %v %d %d", sender, socket.writes.Load(), socket.closes.Load())
			}
		}
	})
	t.Run("cancelled during setup", func(t *testing.T) {
		for _, expired := range []bool{false, true} {
			ctx, cancel := context.WithCancel(context.Background())
			socket := &fakeSocket{}
			a := testAdapter(func(Target, [102]byte) (payloadSocket, error) { cancel(); return socket, nil })
			want := "wol_cancelled"
			if expired {
				ctx, cancel = context.WithTimeout(context.Background(), time.Millisecond)
				defer cancel()
				a = testAdapter(func(Target, [102]byte) (payloadSocket, error) { <-ctx.Done(); return socket, nil })
				want = "wol_deadline"
			}
			sender, err := a.Prepare(ctx, testTarget(), packet)
			requireCode(t, err, want)
			if sender != nil || socket.closes.Load() != 1 || socket.writes.Load() != 0 {
				t.Fatal("setup cancellation leaked/invoked")
			}
		}
	})
	t.Run("no payload or enumeration", func(t *testing.T) {
		socket := &fakeSocket{}
		sender := prepareFake(t, context.Background(), socket)
		if socket.writes.Load() != 0 {
			t.Fatal("prepare wrote")
		}
		requireCode(t, sender.Close(), "")
		requireCode(t, sender.Close(), "")
		if socket.closes.Load() != 1 {
			t.Fatal("repeated close")
		}
	})
	t.Run("nil socket fails closed", func(t *testing.T) {
		a := testAdapter(func(Target, [102]byte) (payloadSocket, error) { return nil, nil })
		sender, err := a.Prepare(context.Background(), testTarget(), packet)
		requireCode(t, err, "wol_prepare_failed")
		if sender != nil {
			t.Fatal("sender on failure")
		}
	})
}

func TestWriteOnceOutcomeBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name string
		n    int
		err  error
		want SendResult
	}{{"accepted", 102, nil, SendResult{Accepted102, ""}}, {"short", 101, nil, SendResult{InvokedUncertain, "wol_send_unknown"}}, {"zero", 0, nil, SendResult{InvokedUncertain, "wol_send_unknown"}}, {"error", 0, errors.New("raw failure"), SendResult{InvokedUncertain, "wol_send_unknown"}}, {"full with error", 102, errors.New("uncertain"), SendResult{InvokedUncertain, "wol_send_unknown"}}, {"oversize", 103, nil, SendResult{InvokedUncertain, "wol_send_unknown"}}} {
		t.Run(tc.name, func(t *testing.T) {
			socket := &fakeSocket{writeFn: func(time.Time) (int, error) { return tc.n, tc.err }}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			sender := prepareFake(t, ctx, socket)
			if got := sender.WriteOnce(time.Now().Add(time.Second)); got != tc.want {
				t.Fatalf("got %v", got)
			}
			cancel()
			_ = sender.Close()
			for n := 0; n < 3; n++ {
				if got := sender.WriteOnce(time.Time{}); got != tc.want {
					t.Fatal("outcome downgraded", got)
				}
			}
			if socket.writes.Load() != 1 || socket.closes.Load() != 1 {
				t.Fatal("resend/resource", socket.writes.Load(), socket.closes.Load())
			}
		})
	}
	for _, tc := range []struct {
		name     string
		prepare  func(context.CancelFunc, PreparedSender)
		deadline time.Time
		want     SendResult
	}{{"close", func(_ context.CancelFunc, s PreparedSender) { _ = s.Close() }, time.Now().Add(time.Hour), SendResult{NotInvoked, "wol_cancelled"}}, {"cancel", func(c context.CancelFunc, _ PreparedSender) { c() }, time.Now().Add(time.Hour), SendResult{NotInvoked, "wol_cancelled"}}, {"deadline", func(context.CancelFunc, PreparedSender) {}, time.Now().Add(-time.Hour), SendResult{NotInvoked, "wol_deadline"}}, {"zero deadline", func(context.CancelFunc, PreparedSender) {}, time.Time{}, SendResult{NotInvoked, "wol_deadline"}}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			socket := &fakeSocket{}
			sender := prepareFake(t, ctx, socket)
			tc.prepare(cancel, sender)
			if got := sender.WriteOnce(tc.deadline); got != tc.want {
				t.Fatal(got)
			}
			_ = sender.Close()
			if got := sender.WriteOnce(time.Now().Add(time.Hour)); got != tc.want || socket.writes.Load() != 0 || socket.closes.Load() != 1 {
				t.Fatal("prewrite state changed", got)
			}
		})
	}
	t.Run("context deadline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
		defer cancel()
		socket := &fakeSocket{writeFn: func(deadline time.Time) (int, error) {
			if time.Until(deadline) > 250*time.Millisecond || !deadline.After(time.Now()) {
				t.Fatal("unbounded deadline", deadline)
			}
			return 102, nil
		}}
		sender := prepareFake(t, ctx, socket)
		if sender.WriteOnce(time.Now().Add(time.Hour)).Disposition != Accepted102 {
			t.Fatal("not accepted")
		}
	})
	t.Run("earlier context deadline", func(t *testing.T) {
		bound := time.Now().Add(100 * time.Millisecond)
		ctx, cancel := context.WithDeadline(context.Background(), bound)
		defer cancel()
		socket := &fakeSocket{writeFn: func(deadline time.Time) (int, error) {
			if !deadline.Equal(bound) {
				t.Fatal("ignored context deadline")
			}
			return 102, nil
		}}
		sender := prepareFake(t, ctx, socket)
		if sender.WriteOnce(time.Now().Add(time.Hour)).Disposition != Accepted102 {
			t.Fatal("not accepted")
		}
	})
	t.Run("concurrent cached and close after invocation", func(t *testing.T) {
		entered, release := make(chan struct{}), make(chan struct{})
		socket := &fakeSocket{writeFn: func(time.Time) (int, error) { close(entered); <-release; return 102, nil }}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		sender := prepareFake(t, ctx, socket)
		first := make(chan SendResult, 1)
		go func() { first <- sender.WriteOnce(time.Now().Add(time.Second)) }()
		<-entered
		const callers = 32
		results := make(chan SendResult, callers)
		var wg sync.WaitGroup
		for n := 0; n < callers; n++ {
			wg.Add(1)
			go func() { defer wg.Done(); results <- sender.WriteOnce(time.Time{}) }()
		}
		closed := make(chan struct{})
		go func() { _ = sender.Close(); close(closed) }()
		cancel()
		close(release)
		want := SendResult{Accepted102, ""}
		if got := <-first; got != want {
			t.Fatal(got)
		}
		wg.Wait()
		close(results)
		for got := range results {
			if got != want {
				t.Fatal("inconsistent", got)
			}
		}
		<-closed
		if socket.writes.Load() != 1 || socket.closes.Load() != 1 {
			t.Fatal("resend/resource")
		}
	})
	t.Run("close error cannot downgrade", func(t *testing.T) {
		failure := errors.New("private close error")
		socket := &fakeSocket{closeFn: func() error { return failure }}
		sender := prepareFake(t, context.Background(), socket)
		want := SendResult{Accepted102, ""}
		if got := sender.WriteOnce(time.Now().Add(time.Second)); got != want {
			t.Fatal(got)
		}
		for n := 0; n < 2; n++ {
			requireCode(t, sender.Close(), "wol_prepare_failed")
			if sender.WriteOnce(time.Time{}) != want {
				t.Fatal("downgraded")
			}
		}
		if socket.closes.Load() != 1 {
			t.Fatal("close repeated")
		}
	})
}
