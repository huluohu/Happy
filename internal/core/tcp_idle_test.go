package core

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func idleTCPPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	a, err := net.DialTimeout("tcp4", l.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	b, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return a, b
}

func TestTCPIdleSharedActivityAndExpiry(t *testing.T) {
	for _, direction := range []string{"read", "write"} {
		t.Run(direction, func(t *testing.T) {
			a, peerA := idleTCPPair(t)
			b, peerB := idleTCPPair(t)
			activity, err := newTCPIdleActivity(a, b, 500*time.Millisecond)
			if err != nil {
				t.Fatal(err)
			}
			left, right := tcpIdleIO{a, activity}, tcpIdleIO{b, activity}
			result := make(chan error, 1)
			go func() { data := make([]byte, 1); _, e := io.ReadFull(left, data); result <- e }()
			for i := 0; i < 16; i++ {
				peerB.SetDeadline(time.Now().Add(time.Second))
				buf := make([]byte, 1)
				if direction == "write" {
					if _, err = right.Write([]byte{1}); err != nil {
						t.Fatal(err)
					}
					if _, err = io.ReadFull(peerB, buf); err != nil {
						t.Fatal(err)
					}
				} else {
					if _, err = peerB.Write([]byte{1}); err != nil {
						t.Fatal(err)
					}
					if _, err = io.ReadFull(right, buf); err != nil {
						t.Fatal(err)
					}
				}
				select {
				case e := <-result:
					t.Fatalf("quiet direction expired during opposite activity: %v", e)
				default:
				}
				time.Sleep(75 * time.Millisecond)
			}
			peerA.SetWriteDeadline(time.Now().Add(time.Second))
			if _, err = peerA.Write([]byte{2}); err != nil {
				t.Fatal(err)
			}
			select {
			case err = <-result:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("pending read did not complete")
			}
			start := time.Now()
			_, err = left.Read(make([]byte, 1))
			var timeout net.Error
			if !errors.As(err, &timeout) || !timeout.Timeout() {
				t.Fatalf("idle read: %v", err)
			}
			if time.Since(start) > 2*time.Second {
				t.Fatal("idle expiry not bounded")
			}
		})
	}
}

func TestTCPIdleDeadlineFailureClosesBothSockets(t *testing.T) {
	for _, at := range []string{"initial", "renewal"} {
		t.Run(at, func(t *testing.T) {
			a, peerA := idleTCPPair(t)
			b, peerB := idleTCPPair(t)
			if at == "initial" {
				a.Close()
			}
			activity, err := newTCPIdleActivity(a, b, time.Second)
			if at == "renewal" {
				if err != nil {
					t.Fatal(err)
				}
				a.Close()
				_, err = (tcpIdleIO{b, activity}).Write([]byte{1})
				peerB.SetReadDeadline(time.Now().Add(time.Second))
				if _, e := io.ReadFull(peerB, make([]byte, 1)); e != nil {
					t.Fatal(e)
				}
			}
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("deadline failure: %v", err)
			}
			for _, peer := range []net.Conn{peerA, peerB} {
				peer.SetReadDeadline(time.Now().Add(time.Second))
				if _, e := peer.Read(make([]byte, 1)); e != io.EOF {
					t.Fatalf("peer not closed: %v", e)
				}
			}
		})
	}
}

// Catches both the old fixed lifetime and a one-sided deadline refresh. The
// target returns no bytes until the client half-closes after more than a minute.
// Every tick is acknowledged out-of-band by the real target Read, not by TCP
// write acceptance alone. No production clock or timeout is replaced.
func TestTCPForwardActiveBeyondDefaultIdleTimeout(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	f, err := newForward(Spec{Name: "long-active", Listen: "127.0.0.1:0", Target: l.Addr().String(), Enabled: true}, make(chan struct{}, 128))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.close)
	f.start()
	c, err := net.DialTimeout("tcp4", f.l.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	u, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	observed := make(chan error, 1)
	finished := make(chan struct{})
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop); u.Close(); <-finished })
	go func() {
		defer close(finished)
		b := make([]byte, 1)
		for {
			_, e := io.ReadFull(u, b)
			if e != nil {
				select {
				case observed <- e:
				case <-stop:
				}
				return
			}
			select {
			case observed <- nil:
			case <-stop:
				return
			}
		}
	}()
	start := time.Now()
	for {
		c.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if _, err = c.Write([]byte{0x6D}); err != nil {
			t.Fatalf("active write at %v: %v", time.Since(start), err)
		}
		select {
		case err = <-observed:
			if err != nil {
				t.Fatalf("active target read at %v: %v", time.Since(start), err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("target did not read active traffic")
		}
		if time.Since(start) >= 63*time.Second {
			break
		}
		time.Sleep(time.Second)
	}
	if err = c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-observed:
		if err != io.EOF {
			t.Fatalf("half-close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("half-close did not reach target")
	}
	u.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err = u.Write([]byte("complete")); err != nil {
		t.Fatal(err)
	}
	u.(*net.TCPConn).CloseWrite()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "complete" {
		t.Fatalf("response after half-close: %q %v", got, err)
	}
	<-finished
}

func TestTCPForwardDefaultIdleClosesAndReleases(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	budget := make(chan struct{}, 128)
	f, err := newForward(Spec{Name: "quiet-idle", Listen: "127.0.0.1:0", Target: l.Addr().String(), Enabled: true}, budget)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.close)
	f.start()
	c, err := net.DialTimeout("tcp4", f.l.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	u, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	start := time.Now()
	c.SetReadDeadline(time.Now().Add(65 * time.Second))
	if _, err = c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("idle client was not closed: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 59*time.Second || elapsed > 65*time.Second {
		t.Fatalf("default idle duration %v", elapsed)
	}
	u.SetReadDeadline(time.Now().Add(time.Second))
	if _, err = u.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("idle target was not closed: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		count := len(f.conns)
		f.mu.Unlock()
		if count == 0 && len(budget) == 0 && f.forwardingObservation().snapshot().TCP.Active == 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("idle session retained connections, budget or active observation")
}
