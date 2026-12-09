package core

import (
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestUDPColdStartOccupiedRouteRequiresFreshApprovalAndKeepsSibling(t *testing.T) {
	targetA, observedA := udpFixture(t)
	targetB, observedB := udpFixture(t)
	a := udpSpec(t, targetA.LocalAddr().String())
	b := udpSpec(t, targetB.LocalAddr().String())
	for b.Listen == a.Listen {
		b.Listen = freeUDP(t)
	}
	a.Name, b.Name = "udp-cold-a", "udp-cold-b"
	a.UDPIdleSeconds, b.UDPIdleSeconds = 15, 15
	path := filepath.Join(t.TempDir(), "state.json")
	initial, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(initial.Close)
	applyForwardingSpec(t, initial, a, "cold-a-enable")
	applyForwardingSpec(t, initial, b, "cold-b-enable")
	initial.Close()
	occupied, err := net.ListenPacket("udp4", a.Listen)
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	g, err := Open(path)
	if err != nil {
		t.Fatal("one occupied route blocked management restart", err)
	}
	defer g.Close()
	read := func() State {
		t.Helper()
		s, err := g.Snapshot(owner)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := read(); s.Runtime[a.Name] != "failed" || s.Runtime[b.Name] != "listening" || s.AppliedVersion != 0 {
		t.Fatalf("wrong cold-start scope: %+v (applied=%d)", s.Runtime, s.AppliedVersion)
	}
	if len(g.connectionBudget) != 0 {
		t.Fatal("startup consumed a transfer association without traffic")
	}
	bClient := udpClient(t, b.Listen)
	seen := func(c <-chan udpObservation, payload string) string {
		t.Helper()
		select {
		case event := <-c:
			if string(event.data) != payload {
				t.Fatalf("unexpected payload %q instead of %q", event.data, payload)
			}
			return event.peer.String()
		case <-time.After(time.Second):
			t.Fatalf("missing real target data %q", payload)
		}
		return ""
	}
	udpEcho(t, bClient, []byte("sibling-before-recovery"))
	bSocket := seen(observedB, "sibling-before-recovery")
	bGeneration := read().ForwardingDiagnostics[b.Name].Instance
	if bGeneration == "" {
		t.Fatal("healthy sibling missing runtime generation")
	}
	p, err := g.Preview(owner, a)
	if err != nil {
		t.Fatal(err)
	}
	failed, err := g.Execute(owner, p.ID, "cold-a-attempt-with-port-leased")
	if err != nil || failed.Status != "failed" || failed.Code != "listen_failed" {
		t.Fatalf("outstanding port lease not reported: %+v, %v", failed, err)
	}
	if err := occupied.Close(); err != nil {
		t.Fatal(err)
	}
	replay, err := g.Execute(owner, p.ID, "cold-a-attempt-with-port-leased")
	if err != nil || replay.ID != failed.ID || replay.Status != "failed" {
		t.Fatalf("previous failed approval was replayed after port release: %+v, %v", replay, err)
	}
	if s := read(); s.Runtime[a.Name] != "failed" || s.AppliedVersion != 0 {
		t.Fatal("released port started without fresh approval")
	}
	idle, err := net.ListenPacket("udp4", a.Listen)
	if err != nil {
		t.Fatalf("replay silently acquired the UDP port: %v", err)
	}
	idle.Close()
	stopped := a
	stopped.Enabled = false
	applyForwardingSpec(t, g, stopped, "cold-a-explicit-stop")
	if s := read(); s.Runtime[a.Name] != "stopped" || s.AppliedVersion != s.Version {
		t.Fatalf("acknowledged stop failed to clear only A's fault: %+v (applied=%d)", s.Runtime, s.AppliedVersion)
	}
	applyForwardingSpec(t, g, a, "cold-a-fresh-start")
	udpEcho(t, udpClient(t, a.Listen), []byte("route-a-fresh-data"))
	seen(observedA, "route-a-fresh-data")
	udpEcho(t, bClient, []byte("sibling-after-recovery"))
	if again := seen(observedB, "sibling-after-recovery"); again != bSocket {
		t.Fatalf("recovering A changed B's upstream socket: %s != %s", again, bSocket)
	}
	if s := read(); s.Runtime[a.Name] != "listening" || s.Runtime[b.Name] != "listening" ||
		s.AppliedVersion != s.Version || s.ForwardingDiagnostics[b.Name].Instance != bGeneration || len(g.connectionBudget) != 2 {
		t.Fatalf("bad final scope: %+v (applied=%d, budget=%d)", s.Runtime, s.AppliedVersion, len(g.connectionBudget))
	}
}
