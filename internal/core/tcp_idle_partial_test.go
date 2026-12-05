package core

import (
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

type idleIOResult struct {
	n   int
	err error
}

func TestTCPIdlePreservesPositiveNonDeadlineErrorsAndShortWrite(t *testing.T) {
	a, _ := idleTCPPair(t)
	b, _ := idleTCPPair(t)
	activity, err := newTCPIdleActivity(a, b, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	transportTimeout := &net.OpError{Op: "read", Net: "tcp", Err: syscall.ETIMEDOUT}
	for _, original := range []error{io.EOF, transportTimeout} {
		for _, direction := range []string{"read", "write"} {
			conn := &idleScriptConn{Conn: a, results: []idleIOResult{{2, original}}}
			wrapped := tcpIdleIO{conn, activity}
			var n int
			var got error
			if direction == "read" {
				n, got = wrapped.Read(make([]byte, 4))
			} else {
				n, got = wrapped.Write([]byte("abcd"))
			}
			if n != 2 || !errors.Is(got, original) || conn.calls != 1 {
				t.Errorf("%s lost positive-byte error: %d %v calls=%d", direction, n, got, conn.calls)
			}
		}
	}
	conn := &idleScriptConn{Conn: b, results: []idleIOResult{{2, nil}}}
	n, err := io.Copy(tcpIdleIO{conn, activity}, strings.NewReader("abcdef"))
	if n != 2 || !errors.Is(err, io.ErrShortWrite) || conn.calls != 1 {
		t.Fatalf("short write repaired or hidden: %d %v calls=%d", n, err, conn.calls)
	}
}

// Scripted only at the syscall-result boundary: real TCP cannot deterministically
// produce a positive partial result and deadline error on demand. These tests
// prove retry/error semantics, not network progress or socket behavior.
type idleScriptConn struct {
	net.Conn
	results []idleIOResult
	writes  []string
	calls   int
}

func (c *idleScriptConn) result() (int, error) {
	c.calls++
	if len(c.results) == 0 {
		return 0, io.EOF
	}
	r := c.results[0]
	c.results = c.results[1:]
	return r.n, r.err
}
func (c *idleScriptConn) Read(p []byte) (int, error) { return c.result() }
func (c *idleScriptConn) Write(p []byte) (int, error) {
	c.writes = append(c.writes, string(p))
	return c.result()
}

func TestTCPIdlePartialDeadlineProgress(t *testing.T) {
	a, _ := idleTCPPair(t)
	b, _ := idleTCPPair(t)
	activity, err := newTCPIdleActivity(a, b, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	read := &idleScriptConn{Conn: a, results: []idleIOResult{{2, os.ErrDeadlineExceeded}}}
	if n, e := (tcpIdleIO{read, activity}).Read(make([]byte, 4)); n != 2 || e != nil {
		t.Errorf("positive read discarded renewal: %d %v", n, e)
	}
	write := &idleScriptConn{Conn: b, results: []idleIOResult{{3, os.ErrDeadlineExceeded}, {3, nil}}}
	if n, e := (tcpIdleIO{write, activity}).Write([]byte("abcdef")); n != 6 || e != nil {
		t.Errorf("partial write did not complete remaining suffix: %d %v", n, e)
	}
	if len(write.writes) != 2 || write.writes[0] != "abcdef" || write.writes[1] != "def" {
		t.Errorf("duplicated or omitted write prefix: %v", write.writes)
	}
	permanent := errors.New("permanent write failure")
	write = &idleScriptConn{Conn: b, results: []idleIOResult{{2, os.ErrDeadlineExceeded}, {1, permanent}}}
	if n, e := (tcpIdleIO{write, activity}).Write([]byte("abcdef")); n != 3 || !errors.Is(e, permanent) {
		t.Errorf("partial failure lost cumulative bytes/error: %d %v", n, e)
	}
}

func TestTCPIdleNetworkTimeoutIsNotRetried(t *testing.T) {
	a, _ := idleTCPPair(t)
	b, _ := idleTCPPair(t)
	activity, err := newTCPIdleActivity(a, b, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	transportTimeout := &net.OpError{Op: "read", Net: "tcp", Err: syscall.ETIMEDOUT}
	for _, direction := range []string{"read", "write"} {
		conn := &idleScriptConn{Conn: a, results: []idleIOResult{{0, transportTimeout}}}
		wrapped := tcpIdleIO{conn, activity}
		var e error
		if direction == "read" {
			_, e = wrapped.Read(make([]byte, 1))
		} else {
			_, e = wrapped.Write([]byte{1})
		}
		if !errors.Is(e, transportTimeout) || conn.calls != 1 {
			t.Errorf("%s retried transport failure: %v calls=%d", direction, e, conn.calls)
		}
	}
}
