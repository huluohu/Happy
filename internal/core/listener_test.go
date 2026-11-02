package core

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestCappedListenerRejectsBeyondGlobalBudgetAndReleases(t *testing.T) {
	raw, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	l := &cappedListener{Listener: raw, local: make(chan struct{}, 2), global: make(chan struct{}, 1)}
	defer l.Close()
	accepted := make(chan net.Conn, 2)
	go func() {
		for i := 0; i < 2; i++ {
			c, e := l.Accept()
			if e != nil {
				return
			}
			accepted <- c
		}
	}()
	a, e := net.Dial("tcp", l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	first := <-accepted
	b, e := net.Dial("tcp", l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	b.SetReadDeadline(time.Now().Add(time.Second))
	data := make([]byte, 1)
	_, e = b.Read(data)
	b.Close()
	if e != io.EOF {
		t.Fatal("over-budget connection not rejected", e)
	}
	first.Close()
	c, e := net.Dial("tcp", l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	select {
	case last := <-accepted:
		last.Close()
	case <-time.After(time.Second):
		t.Fatal("budget not released")
	}
	if len(l.global) != 0 || len(l.local) != 0 {
		t.Fatal("admission slots leaked")
	}
}
