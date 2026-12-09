package core

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestTCPListenerFailureRetiresOnlyOwnedForwardAndAllowsRestart(t *testing.T) {
	g := openTest(t)
	a, b := spec(t), spec(t)
	for b.Listen == a.Listen {
		b.Listen = freeAddress(t)
	}
	b.Name = "sibling"
	applyForwardingSpec(t, g, a, "tcp-fail-a")
	applyForwardingSpec(t, g, b, "tcp-fail-b")
	speak := func(c net.Conn, msg string) {
		t.Helper()
		if err := c.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(c, msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil || string(got) != msg {
			t.Fatalf("echo %q: %q %v", msg, got, err)
		}
	}
	connect := func(addr string) net.Conn {
		t.Helper()
		c, err := net.DialTimeout("tcp4", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	ca, cb := connect(a.Listen), connect(b.Listen)
	speak(ca, "a-before")
	speak(cb, "b-before")
	g.mu.Lock()
	owned := g.forwards[a.Name]
	g.mu.Unlock()
	if err := owned.l.Close(); err != nil {
		t.Fatal(err)
	} // fail this actual loopback listener, not its owner
	failed := waitForwardingView(t, g, a.Name, func(d map[string]any) bool { return d["code"] == "listener_failed" })
	snapshot, err := g.Snapshot(owner)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Runtime[a.Name] != "failed" || snapshot.Runtime[b.Name] != "listening" || snapshot.AppliedVersion != 0 {
		t.Fatalf("failed accept left incorrect runtime/applied state: %v, %d", snapshot.Runtime, snapshot.AppliedVersion)
	}
	if err := ca.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := ca.Read(make([]byte, 1)); err == nil {
		t.Fatal("failed forward retained its established client")
	} else if failure, ok := err.(net.Error); ok && failure.Timeout() {
		t.Fatal("failed forward left its established client open")
	}
	speak(cb, "b-after")
	// An ordinary target-only edit of an enabled rule must not hot-reuse
	// the dead listener. It must bind a new generation on the same address.
	a.Target = echo(t)
	applyForwardingSpec(t, g, a, "tcp-fail-retarget")
	current := forwardingView(t, g, owner, a.Name)
	instance, _ := current["instance"].(string)
	if instance == "" || instance == failed["instance"] {
		t.Fatalf("retarget did not replace the failed forwarding generation: %#v", current)
	}
	speak(connect(a.Listen), "a-retargeted")
	speak(cb, "b-after-retarget")
	// Stopping and re-enabling through the owner workflow must bind the same address again.
	a.Enabled = false
	applyForwardingSpec(t, g, a, "tcp-fail-stop")
	a.Enabled = true
	applyForwardingSpec(t, g, a, "tcp-fail-restart")
	speak(connect(a.Listen), "a-restored")
	speak(cb, "b-unaffected")
}
