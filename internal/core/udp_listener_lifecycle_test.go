package core

import (
	"testing"
	"time"
)

func TestUDPListenerFailureKeepsSiblingAssociationAndRebindsOnRetarget(t *testing.T) {
	before, _ := udpFixture(t)
	sibling, seenSibling := udpFixture(t)
	after, seenAfter := udpFixture(t)
	g := openTest(t)
	a := udpSpec(t, before.LocalAddr().String())
	b := udpSpec(t, sibling.LocalAddr().String())
	for b.Listen == a.Listen {
		b.Listen = freeUDP(t)
	}
	a.UDPIdleSeconds, b.UDPIdleSeconds = 15, 15
	b.Name = "udp-sibling"
	applyForwardingSpec(t, g, a, "udp-fault-a")
	applyForwardingSpec(t, g, b, "udp-fault-b")
	ca, cb := udpClient(t, a.Listen), udpClient(t, b.Listen)
	witness := func(stream <-chan udpObservation, message string) string {
		t.Helper()
		select {
		case ob := <-stream:
			if string(ob.data) != message {
				t.Fatalf("unexpected upstream payload: %q, need %q", ob.data, message)
			}
			return ob.peer.String()
		case <-time.After(time.Second):
			t.Fatalf("backend did not receive %q", message)
			return ""
		}
	}
	udpEcho(t, ca, []byte("a-before"))
	udpEcho(t, cb, []byte("b-before"))
	peer := witness(seenSibling, "b-before")
	g.mu.Lock()
	failedRelay := g.forwards[a.Name].udp
	siblingRelay := g.forwards[b.Name].udp
	g.mu.Unlock()
	if err := failedRelay.conn.Close(); err != nil {
		t.Fatal(err)
	}
	failed := waitForwardingView(t, g, a.Name, func(d map[string]any) bool {
		return d["code"] == "listener_failed"
	})
	state, err := g.Snapshot(owner)
	if err != nil || state.Runtime[a.Name] != "failed" ||
		state.Runtime[b.Name] != "listening" || state.AppliedVersion != 0 {
		t.Fatalf("bad failure scope: %v at %d, %v", state.Runtime, state.AppliedVersion, err)
	}
	failedRelay.close() // Join the faulted worker before checking budget.
	if d := failedRelay.diagnostic.snapshot(); d.Code != "listener_failed" || d.UDP.Active != 0 {
		t.Fatalf("failure was overwritten or leaked associations: %+v", d)
	}
	if len(g.connectionBudget) != 1 {
		t.Fatalf("failure lost sibling budget or leaked its own: %d", len(g.connectionBudget))
	}
	udpEcho(t, cb, []byte("b-after"))
	if got := witness(seenSibling, "b-after"); got != peer {
		t.Fatalf("sibling association changed: %s != %s", got, peer)
	}

	replacement := a
	replacement.Target = after.LocalAddr().String()
	if _, err := g.Preview(owner, replacement); err == nil || err.Error() != "udp_policy_change_requires_restart" {
		t.Fatalf("unexpected live UDP retarget decision: %v", err)
	}
	a.Enabled = false
	applyForwardingSpec(t, g, a, "udp-fault-approved-stop")
	applyForwardingSpec(t, g, replacement, "udp-fault-approved-retarget-start")
	current := forwardingView(t, g, owner, a.Name)
	if instance, ok := current["instance"].(string); !ok || instance == "" || instance == failed["instance"] {
		t.Fatalf("retarget reused faulted generation: %v", current)
	}
	g.mu.Lock()
	stillSibling := g.forwards[b.Name].udp == siblingRelay
	g.mu.Unlock()
	if !stillSibling {
		t.Fatal("retarget restarted unrelated UDP forward")
	}
	udpEcho(t, udpClient(t, a.Listen), []byte("a-retargeted"))
	witness(seenAfter, "a-retargeted")
	udpEcho(t, cb, []byte("b-final"))
	if got := witness(seenSibling, "b-final"); got != peer {
		t.Fatalf("retarget changed sibling association: %s != %s", got, peer)
	}
}
