package core

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func liveBytesEchoTarget(t *testing.T, v6 bool) string {
	t.Helper()
	l, e := net.Listen(forwardingFamilyNetwork("tcp", v6), forwardingFamilyAddress(v6))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return l.Addr().String()
}
func TestTCPLiveBytesBeforeEOFAndNoCompletionDoubleCount(t *testing.T) {
	for _, listen6 := range []bool{false, true} {
		t.Run(forwardingFamilyNetwork("tcp", listen6), func(t *testing.T) {
			g := openTest(t)
			reserve, e := net.Listen(forwardingFamilyNetwork("tcp", listen6), forwardingFamilyAddress(listen6))
			if e != nil {
				t.Fatal(e)
			}
			address := reserve.Addr().String()
			reserve.Close()
			s := Spec{Name: "live", Kind: "tcp", Listen: address, Target: liveBytesEchoTarget(t, !listen6), Enabled: true}
			applyForwardingSpec(t, g, s, "live-start")
			c, e := net.DialTimeout(forwardingFamilyNetwork("tcp", listen6), address, time.Second)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			total := 0
			for _, payload := range []string{"first-live-chunk", "second-live-chunk"} {
				if _, e = c.Write([]byte(payload)); e != nil {
					t.Fatal(e)
				}
				b := make([]byte, len(payload))
				if _, e = io.ReadFull(c, b); e != nil || string(b) != payload {
					t.Fatal("actual echo", e)
				}
				total += len(payload)
				t.Logf("before EOF after actual echo, expected %d each direction: %#v", total, forwardingView(t, g, owner, s.Name)["tcp"])
				waitForwardingView(t, g, s.Name, func(d map[string]any) bool {
					v, _ := d["tcp"].(map[string]any)
					return v["active"] == float64(1) && v["bytesToTarget"] == float64(total) && v["bytesToClient"] == float64(total)
				})
			}
			if e = c.(*net.TCPConn).CloseWrite(); e != nil {
				t.Fatal(e)
			}
			if b, e := io.ReadAll(c); e != nil || len(b) != 0 {
				t.Fatal("half close", b, e)
			}
			d := waitForwardingView(t, g, s.Name, func(d map[string]any) bool { v, _ := d["tcp"].(map[string]any); return v["active"] == float64(0) })
			v := d["tcp"].(map[string]any)
			if v["bytesToTarget"] != float64(total) || v["bytesToClient"] != float64(total) {
				t.Fatal("completion duplicated bytes", v)
			}
		})
	}
}

func TestTCPLiveBytesHotGenerationAndStop(t *testing.T) {
	budget := make(chan struct{}, 128)
	s := Spec{Name: "live-hot", Kind: "tcp", Listen: "127.0.0.1:0", Target: liveBytesEchoTarget(t, false), Enabled: true}
	f, e := newForward(s, budget)
	if e != nil {
		t.Fatal(e)
	}
	defer f.close()
	f.start()
	dial := func() net.Conn {
		t.Helper()
		c, e := net.DialTimeout("tcp4", f.address(), time.Second)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	exchange := func(c net.Conn, payload string) {
		t.Helper()
		c.SetDeadline(time.Now().Add(time.Second))
		if _, e := c.Write([]byte(payload)); e != nil {
			t.Fatal(e)
		}
		b := make([]byte, len(payload))
		if _, e := io.ReadFull(c, b); e != nil || string(b) != payload {
			t.Fatal("echo", e)
		}
	}
	old := f.forwardingObservation()
	c := dial()
	exchange(c, "old")
	waitPassive(t, old, func(d ForwardingDiagnostic) bool {
		return d.TCP.BytesToClient == 3 && d.TCP.BytesToTarget == 3 && d.TCP.Active == 1
	})
	s.Target = liveBytesEchoTarget(t, true)
	f.setSpec(s)
	current := f.forwardingObservation()
	if old == current {
		t.Fatal("generation not replaced")
	}
	exchange(c, "previous")
	waitPassive(t, old, func(d ForwardingDiagnostic) bool { return d.TCP.BytesToClient == 11 && d.TCP.BytesToTarget == 11 })
	if d := current.snapshot(); d.TCP.BytesToClient != 0 || d.TCP.BytesToTarget != 0 || d.TCP.Active != 0 {
		t.Fatal("old live bytes leaked into new generation", d)
	}
	fresh := dial()
	exchange(fresh, "new")
	waitPassive(t, current, func(d ForwardingDiagnostic) bool {
		return d.TCP.BytesToClient == 3 && d.TCP.BytesToTarget == 3 && d.TCP.Active == 1
	})
	f.close()
	for _, conn := range []net.Conn{c, fresh} {
		conn.SetReadDeadline(time.Now().Add(time.Second))
		if _, e := conn.Read(make([]byte, 1)); e == nil {
			t.Fatal("stop left socket live")
		}
	}
	waitPassive(t, current, func(d ForwardingDiagnostic) bool { return d.TCP.Active == 0 })
	waitPassive(t, old, func(d ForwardingDiagnostic) bool { return d.TCP.Active == 0 })
	if len(budget) != 0 {
		t.Fatal("stop leaked global reservation")
	}
	if d := current.snapshot(); d.TCP.BytesToClient != 3 || d.TCP.BytesToTarget != 3 {
		t.Fatal("stop completion changed live totals", d)
	}
}

// Scripted syscall-result boundaries complement, not replace, the real socket
// tests: partial-positive-plus-error is not deterministically induced on TCP.
func TestTCPLiveBytesWriteBoundaries(t *testing.T) {
	permanent := errors.New("scripted permanent failure")
	transport := &net.OpError{Op: "write", Net: "tcp", Err: syscall.ETIMEDOUT}
	cases := []struct {
		name    string
		results []idleIOResult
		want    int64
		err     error
	}{
		{"deadline-suffix", []idleIOResult{{3, os.ErrDeadlineExceeded}, {3, nil}}, 6, nil},
		{"deadline-then-permanent", []idleIOResult{{2, os.ErrDeadlineExceeded}, {1, permanent}}, 3, permanent},
		{"positive-error", []idleIOResult{{2, permanent}}, 2, permanent},
		{"positive-eof", []idleIOResult{{2, io.EOF}}, 2, io.EOF},
		{"positive-network-timeout", []idleIOResult{{2, transport}}, 2, transport},
		{"zero-error", []idleIOResult{{0, permanent}}, 0, permanent},
		{"zero-nil", []idleIOResult{{0, nil}}, 0, io.ErrShortWrite},
		{"short-nil", []idleIOResult{{2, nil}}, 2, io.ErrShortWrite},
	}
	for _, tc := range cases {
		for _, toTarget := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/toTarget=%v", tc.name, toTarget), func(t *testing.T) {
				a, _ := idleTCPPair(t)
				b, _ := idleTCPPair(t)
				activity, e := newTCPIdleActivity(a, b, time.Second)
				if e != nil {
					t.Fatal(e)
				}
				scripted := &idleScriptConn{Conn: a, results: append([]idleIOResult(nil), tc.results...)}
				d := newForwardingObservation("tcp")
				wrapped := tcpIdleIO{tcpObservedConn{scripted, d, toTarget}, activity}
				n, e := io.Copy(wrapped, strings.NewReader("abcdef"))
				if n != tc.want || !errors.Is(e, tc.err) {
					t.Fatalf("copy n=%d err=%v", n, e)
				}
				d.tcpCopyFinished(e)
				v := d.snapshot().TCP
				got, other := v.BytesToClient, v.BytesToTarget
				if toTarget {
					got, other = v.BytesToTarget, v.BytesToClient
				}
				if got != uint64(tc.want) || other != 0 {
					t.Fatalf("write accounting %+v", v)
				}
				if scripted.calls != len(tc.results) {
					t.Fatal("unexpected retry", scripted.calls)
				}
				if len(tc.results) > 1 && scripted.writes[1] != "abcdef"[tc.results[0].n:] {
					t.Fatal("accepted prefix retransmitted", scripted.writes)
				}
			})
		}
	}
}

func TestTCPLiveBytesReadZeroStoppedAndSaturation(t *testing.T) {
	a, _ := idleTCPPair(t)
	b, _ := idleTCPPair(t)
	activity, e := newTCPIdleActivity(a, b, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	d := newForwardingObservation("tcp")
	scripted := &idleScriptConn{Conn: a, results: []idleIOResult{{2, nil}}}
	if n, e := (tcpIdleIO{tcpObservedConn{scripted, d, true}, activity}).Read(make([]byte, 4)); n != 2 || e != nil {
		t.Fatal(n, e)
	}
	if d.snapshot().TCP.BytesToTarget != 0 {
		t.Fatal("read was counted")
	}
	d.update("", func(v *ForwardingDiagnostic) {
		v.TCP.BytesToTarget = forwardingCounterMax - 1
		v.TCP.BytesToClient = forwardingCounterMax - 1
	})
	for _, toTarget := range []bool{false, true} {
		scripted = &idleScriptConn{Conn: a, results: []idleIOResult{{4, nil}}}
		if n, e := (tcpObservedConn{scripted, d, toTarget}).Write([]byte("abcd")); n != 4 || e != nil {
			t.Fatal(n, e)
		}
	}
	v := d.snapshot()
	if v.TCP.BytesToTarget != forwardingCounterMax || v.TCP.BytesToClient != forwardingCounterMax {
		t.Fatal("counter failed saturation", v)
	}
	stopped := newForwardingObservation("tcp")
	stopped.stop()
	scripted = &idleScriptConn{Conn: a, results: []idleIOResult{{4, nil}}}
	if _, e := (tcpObservedConn{scripted, stopped, true}).Write([]byte("abcd")); e != nil {
		t.Fatal(e)
	}
	stopped.tcpCopyFinished(errors.New("after stop"))
	v = stopped.snapshot()
	if v.TCP.BytesToTarget != 0 || v.TCP.TransferFailures != 0 || v.Code != "no_traffic" {
		t.Fatal("stopped observation mutated", v)
	}
}

func TestTCPLiveBytesPositiveWriteBeforeRenewalFailure(t *testing.T) {
	a, _ := idleTCPPair(t)
	b, peer := idleTCPPair(t)
	activity, e := newTCPIdleActivity(a, b, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	a.Close() // The other socket fails only when shared deadline renewal starts.
	d := newForwardingObservation("tcp")
	n, e := io.Copy(tcpIdleIO{tcpObservedConn{b, d, false}, activity}, strings.NewReader("actual"))
	if n != 6 || !errors.Is(e, net.ErrClosed) {
		t.Fatal("renewal failure", n, e)
	}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	received, err := io.ReadAll(peer)
	if err != nil || string(received) != "actual" {
		t.Fatal("actual accepted bytes", string(received), err)
	}
	d.tcpCopyFinished(e)
	v := d.snapshot().TCP
	if v.BytesToClient != 6 || v.BytesToTarget != 0 {
		t.Fatal("accepted write lost on renewal failure", v)
	}
}
