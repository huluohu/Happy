package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type udpObservation struct {
	data []byte
	peer *net.UDPAddr
}

func udpFixture(t *testing.T, addresses ...string) (*net.UDPConn, <-chan udpObservation) {
	t.Helper()
	listen := &net.UDPAddr{IP: net.ParseIP("127.0.0.1")}
	if len(addresses) > 0 {
		var e error
		listen, e = net.ResolveUDPAddr("udp4", addresses[0])
		if e != nil {
			t.Fatal(e)
		}
	}
	c, e := net.ListenUDP("udp4", listen)
	if e != nil {
		t.Fatal(e)
	}
	observed := make(chan udpObservation, 256)
	t.Cleanup(func() { c.Close() })
	go func() {
		b := make([]byte, 65536)
		for {
			n, peer, e := c.ReadFromUDP(b)
			if e != nil {
				return
			}
			data := append([]byte{}, b[:n]...)
			select {
			case observed <- udpObservation{data, peer}:
			default:
			}
			c.WriteToUDP(data, peer)
		}
	}()
	return c, observed
}
func freeUDP(t *testing.T) string {
	t.Helper()
	c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if e != nil {
		t.Fatal(e)
	}
	address := c.LocalAddr().String()
	c.Close()
	return address
}
func udpSpec(t *testing.T, target string) Spec {
	t.Helper()
	var s Spec
	b, _ := json.Marshal(map[string]any{"kind": "udp", "name": "udp", "listen": freeUDP(t), "target": target, "enabled": true, "udpIdleSeconds": 1, "udpMaxSessions": 2})
	json.Unmarshal(b, &s)
	return s
}
func udpClient(t *testing.T, address string) *net.UDPConn {
	t.Helper()
	target, e := net.ResolveUDPAddr("udp4", address)
	if e != nil {
		t.Fatal(e)
	}
	c, e := net.DialUDP("udp4", nil, target)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	return c
}
func udpEcho(t *testing.T, c *net.UDPConn, data []byte) {
	t.Helper()
	c.SetDeadline(time.Now().Add(time.Second))
	if _, e := c.Write(data); e != nil {
		t.Fatal(e)
	}
	b := make([]byte, 65536)
	n, e := c.Read(b)
	if e != nil || !bytes.Equal(b[:n], data) {
		t.Fatalf("UDP echo %q: %v", b[:n], e)
	}
}
func TestUDPRequiresApprovalAndIsolatesClients(t *testing.T) {
	up, seen := udpFixture(t)
	g := openTest(t)
	s := udpSpec(t, up.LocalAddr().String())
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal("UDP preview missing:", e)
	}
	before, e := net.ListenPacket("udp4", s.Listen)
	if e != nil {
		t.Fatal("preview started listener", e)
	}
	before.Close()
	select {
	case <-seen:
		t.Fatal("preview sent datagram")
	default:
	}
	if _, e = g.Execute(owner, p.ID, "udp-start"); e != nil {
		t.Fatal(e)
	}
	a, b := udpClient(t, s.Listen), udpClient(t, s.Listen)
	udpEcho(t, a, []byte("client-a"))
	first := <-seen
	udpEcho(t, b, []byte("client-b"))
	second := <-seen
	if first.peer.String() == second.peer.String() {
		t.Fatal("clients share upstream association")
	}
	udpEcho(t, a, []byte{})
	<-seen
	udpEcho(t, b, make([]byte, 8<<10))
	<-seen
	rogue := udpClient(t, first.peer.String())
	rogue.Write([]byte("forged-other-source"))
	a.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, e = a.Read(make([]byte, 100)); e == nil {
		t.Fatal("non-target source reached client")
	}
	largeReply := bytes.Repeat([]byte{0xB4}, 65507)
	if _, e = up.WriteToUDP(largeReply, first.peer); e != nil {
		t.Fatal(e)
	}
	a.SetReadDeadline(time.Now().Add(time.Second))
	response := make([]byte, 65536)
	if n, err := a.Read(response); err != nil || !bytes.Equal(response[:n], largeReply) {
		t.Fatalf("full-size upstream response: length %d, error %v", n, err)
	}
	s = p.After
	s.Enabled = false
	stop, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, stop.ID, "udp-stop"); e != nil {
		t.Fatal(e)
	}
	if len(g.connectionBudget) != 0 {
		t.Fatal("UDP budget leaked")
	}
	bound, e := net.ListenPacket("udp4", s.Listen)
	if e != nil {
		t.Fatal("UDP listener leaked", e)
	}
	bound.Close()
}
func TestUDPRestartAndOccupiedListenFailure(t *testing.T) {
	up, _ := udpFixture(t)
	path := filepath.Join(t.TempDir(), "state.json")
	g, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { g.Close() }()
	s := udpSpec(t, up.LocalAddr().String())
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	occupied, e := net.ListenPacket("udp4", s.Listen)
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.Execute(owner, p.ID, "udp-occupied")
	occupied.Close()
	if e != nil || j.Status != "failed" {
		t.Fatal(j, e)
	}
	p, e = g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, p.ID, "udp-retry"); e != nil {
		t.Fatal(e)
	}
	udpEcho(t, udpClient(t, s.Listen), []byte("before"))
	g.Close()
	if len(g.connectionBudget) != 0 {
		t.Fatal("restart budget leak")
	}
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	udpEcho(t, udpClient(t, s.Listen), []byte("after"))
}

func TestUDPIdleCapsPayloadLimitAndGlobalBudget(t *testing.T) {
	up, seen := udpFixture(t)
	g := openTest(t)
	s := udpSpec(t, up.LocalAddr().String())
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, p.ID, "udp-caps"); e != nil {
		t.Fatal(e)
	}
	a, b, c := udpClient(t, s.Listen), udpClient(t, s.Listen), udpClient(t, s.Listen)
	udpEcho(t, a, []byte("a"))
	<-seen
	udpEcho(t, b, []byte("b"))
	<-seen
	c.SetDeadline(time.Now().Add(100 * time.Millisecond))
	c.Write([]byte("over-cap"))
	if _, e = c.Read(make([]byte, 32)); e == nil {
		t.Fatal("per-service cap exceeded")
	}
	select {
	case <-seen:
		t.Fatal("over-cap sent upstream")
	default:
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(g.connectionBudget) != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(g.connectionBudget) != 0 {
		t.Fatal("idle associations not released")
	}
	udpEcho(t, c, []byte("reclaimed"))
	<-seen
	// IPv4 rejects this before transmission. This does not exercise the relay's
	// defensive oversize branch; no legal IPv4 UDP payload exceeds 65,507 bytes.
	if _, e = c.Write(make([]byte, 65508)); e == nil {
		t.Fatal("IPv4 sender accepted an impossible payload")
	}
	c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, e = c.Read(make([]byte, 65536)); e == nil {
		t.Fatal("rejected sender payload produced a reply")
	}
	select {
	case <-seen:
		t.Fatal("rejected sender payload reached target")
	default:
	}
	g.Close()
	for i := 0; i < cap(g.connectionBudget); i++ {
		g.connectionBudget <- struct{}{}
	}
	// A fresh gateway sharing a full admission budget must not create an association.
	other := openTest(t)
	other.connectionBudget = g.connectionBudget
	s = udpSpec(t, up.LocalAddr().String())
	p, e = other.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = other.Execute(owner, p.ID, "udp-global"); e != nil {
		t.Fatal(e)
	}
	client := udpClient(t, s.Listen)
	client.SetDeadline(time.Now().Add(100 * time.Millisecond))
	client.Write([]byte("global-full"))
	if _, e = client.Read(make([]byte, 32)); e == nil {
		t.Fatal("global cap exceeded")
	}
	other.Close()
	if len(g.connectionBudget) != 128 {
		t.Fatal("foreign budget token released")
	}
	for i := 0; i < 128; i++ {
		<-g.connectionBudget
	}
}

func TestUDPUnavailableTargetRecoversWithoutReachabilityClaim(t *testing.T) {
	target := freeUDP(t)
	g := openTest(t)
	s := udpSpec(t, target)
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal("UDP preview attempted reachability probe", e)
	}
	j, e := g.Execute(owner, p.ID, "udp-missing-target")
	if e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	c := udpClient(t, s.Listen)
	c.SetDeadline(time.Now().Add(100 * time.Millisecond))
	c.Write([]byte("no-target"))
	if _, e = c.Read(make([]byte, 64)); e == nil {
		t.Fatal("invented UDP response")
	}
	udpFixture(t, target)
	udpEcho(t, c, []byte("target-now-running"))
	state, _ := g.Snapshot(owner)
	if state.Runtime[s.Name] != "listening" {
		t.Fatal(state.Runtime)
	}
}
func TestUDPConcurrentTrafficAndClose(t *testing.T) {
	up, _ := udpFixture(t)
	g := openTest(t)
	s := udpSpec(t, up.LocalAddr().String())
	s.UDPMaxSessions = 32
	s.UDPIdleSeconds = 10
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, p.ID, "udp-concurrent"); e != nil {
		t.Fatal(e)
	}
	clients := make([]*net.UDPConn, 20)
	var workers sync.WaitGroup
	errors := make(chan error, 20)
	for i := range clients {
		clients[i] = udpClient(t, s.Listen)
		workers.Add(1)
		go func(i int, c *net.UDPConn) {
			defer workers.Done()
			for j := 0; j < 4; j++ {
				c.SetDeadline(time.Now().Add(2 * time.Second))
				data := []byte(fmt.Sprintf("client-%d-packet-%d", i, j))
				if _, e := c.Write(data); e != nil {
					errors <- e
					return
				}
				b := make([]byte, 128)
				n, e := c.Read(b)
				if e != nil || !bytes.Equal(data, b[:n]) {
					errors <- fmt.Errorf("crossed or lost client%d: %q %v", i, b[:n], e)
					return
				}
			}
		}(i, clients[i])
	}
	workers.Wait()
	close(errors)
	for e := range errors {
		t.Fatal(e)
	}
	for _, c := range clients {
		workers.Add(1)
		go func(c *net.UDPConn) {
			defer workers.Done()
			for j := 0; j < 100; j++ {
				if _, e := c.Write([]byte("during-close")); e != nil {
					return
				}
			}
		}(c)
	}
	g.Close()
	workers.Wait()
	if len(g.connectionBudget) != 0 {
		t.Fatal("concurrent close leaked admission")
	}
	bound, e := net.ListenPacket("udp4", s.Listen)
	if e != nil {
		t.Fatal("listener not released", e)
	}
	bound.Close()
}
func TestUDPPolicyAndApprovalBoundaries(t *testing.T) {
	up, _ := udpFixture(t)
	g := openTest(t)
	s := udpSpec(t, up.LocalAddr().String())
	for _, bad := range []Spec{func() Spec { v := s; v.UDPIdleSeconds = 301; return v }(), func() Spec { v := s; v.UDPMaxSessions = 33; return v }(), func() Spec { v := s; v.Kind = "tcp"; return v }(), func() Spec { v := s; v.UpstreamScheme = "https"; return v }()} {
		if _, e := g.Preview(owner, bad); e == nil {
			t.Fatal("invalid UDP policy accepted", bad)
		}
	}
	viewer := owner
	viewer.Role = "viewer"
	if _, e := g.Preview(viewer, s); e == nil {
		t.Fatal("viewer configured UDP")
	}
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if e = g.Cancel(owner, p.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, p.ID, "udp-cancelled"); e == nil {
		t.Fatal("cancelled UDP approved")
	}
	p, e = g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	first, e := g.Execute(owner, p.ID, "udp-idempotent")
	if e != nil {
		t.Fatal(e)
	}
	again, e := g.Execute(owner, p.ID, "udp-idempotent")
	if e != nil || first.ID != again.ID {
		t.Fatal("UDP retry executed twice", again, e)
	}
	changed := s
	changed.UDPIdleSeconds = 2
	if _, e = g.Preview(owner, changed); e == nil {
		t.Fatal("active UDP policy changed without stop")
	}
}

func TestUDPRetirementCannotClosePublishedAssociation(t *testing.T) {
	up, _ := udpFixture(t)
	s := udpSpec(t, up.LocalAddr().String())
	s.UDPIdleSeconds = 10
	u, e := newUDPRelay(s, make(chan struct{}, 128))
	if e != nil {
		t.Fatal(e)
	}
	defer u.close()
	client := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 40000}
	association := u.association(client)
	u.mu.Lock()
	done := make(chan struct{})
	go func() { association.close(); close(done) }()
	closedWhilePublished := false
	deadline := time.Now().Add(100 * time.Millisecond)
	for time.Now().Before(deadline) {
		if e := association.conn.SetWriteDeadline(time.Now().Add(time.Second)); e != nil {
			closedWhilePublished = true
			break
		}
		time.Sleep(time.Millisecond)
	}
	u.mu.Unlock()
	<-done
	if closedWhilePublished {
		t.Fatal("association socket closed while still available for reuse")
	}
	replacement := u.association(client)
	if replacement == nil || replacement == association {
		t.Fatal("retired association reused")
	}
}

func TestUDPApprovalMakesDefaultLimitsExplicit(t *testing.T) {
	up, _ := udpFixture(t)
	g := openTest(t)
	s := udpSpec(t, up.LocalAddr().String())
	s.UDPIdleSeconds = 0
	s.UDPMaxSessions = 0
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if p.After.UDPIdleSeconds != 30 || p.After.UDPMaxSessions != 32 {
		t.Fatal("approval leaves resource defaults implicit", p.After)
	}
}

func TestUDPListenerFaultReportsFailureAndApprovedReapplyRecovers(t *testing.T) {
	up, _ := udpFixture(t)
	g := openTest(t)
	s := udpSpec(t, up.LocalAddr().String())
	s.UDPIdleSeconds = 10
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, p.ID, "udp-health"); e != nil {
		t.Fatal(e)
	}
	udpEcho(t, udpClient(t, s.Listen), []byte("before-fault"))
	g.forwards[s.Name].udp.conn.Close() // Simulate a fatal socket/worker failure, not an approved disable.
	deadline := time.Now().Add(time.Second)
	var state State
	for time.Now().Before(deadline) {
		state, _ = g.Snapshot(owner)
		if state.Runtime[s.Name] == "failed" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if state.Runtime[s.Name] != "failed" || state.AppliedVersion != 0 {
		t.Fatal("dead UDP listener falsely applied", state.Runtime, state.AppliedVersion)
	}
	deadline = time.Now().Add(time.Second)
	for len(g.connectionBudget) != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(g.connectionBudget) != 0 {
		t.Fatal("failed listener retained associations")
	}
	p, e = g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.Execute(owner, p.ID, "udp-approved-recovery")
	if e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	udpEcho(t, udpClient(t, s.Listen), []byte("after-recovery"))
}
