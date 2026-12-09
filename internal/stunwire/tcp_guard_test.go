package stunwire

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func TestProbeTCPGuardRechecksBeforeBindingWrite(t *testing.T) {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	received := make(chan bool, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		var b [1]byte
		n, err := c.Read(b[:])
		received <- n == 0 && errors.Is(err, io.EOF)
	}()
	changed := errors.New("stun_config_changed")
	calls := 0
	_, e = ProbeTCPGuarded(t.Context(), l.Addr().String(), time.Second, func(fn func() error) error {
		calls++
		if calls == 1 {
			return fn()
		}
		return changed
	})
	if !errors.Is(e, changed) || calls != 2 {
		t.Fatalf("guard was not checked before sending: %d %v", calls, e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	select {
	case empty := <-received:
		if !empty {
			t.Fatal("unexpected payload or connection remained open")
		}
	case <-ctx.Done():
		t.Fatal("no observed connection close")
	}
}

func TestProbeTCPGuardClassifiesCancellationBeforeDialAndWrite(t *testing.T) {
	for _, tc := range []struct {
		name   string
		denyAt int
	}{{"before dial", 1}, {"before binding", 2}} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			calls := 0
			got, err := ProbeTCPGuarded(t.Context(), l.Addr().String(), time.Second, func(fn func() error) error {
				calls++
				if calls == tc.denyAt {
					return fmt.Errorf("operator cancelled the probe: %w", context.Canceled)
				}
				return fn()
			})
			if got != (Observation{}) || calls != tc.denyAt || err == nil || err.Error() != "stun_cancelled" {
				t.Errorf("guard calls=%d; observation=%v; error=%v", calls, got, err)
			}
			if err := l.SetDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			c, err := l.AcceptTCP()
			if tc.denyAt == 1 {
				if err == nil {
					c.Close()
					t.Fatal("connected after preflight denial")
				}
				if e, ok := err.(net.Error); !ok || !e.Timeout() {
					t.Fatal(err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			var b [1]byte
			if n, err := c.Read(b[:]); n != 0 || !errors.Is(err, io.EOF) {
				t.Fatalf("sent STUN payload after denial: n=%d err=%v", n, err)
			}
		})
	}
}
