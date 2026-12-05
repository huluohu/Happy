package stunwire

import (
	"context"
	"errors"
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
