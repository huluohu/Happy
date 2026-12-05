package core

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func tcpPolicySpec(t *testing.T, raw string) Spec {
	t.Helper()
	var s Spec
	if e := json.Unmarshal([]byte(raw), &s); e != nil {
		t.Fatal(e)
	}
	return s
}
func TestTCPResourcePolicyActualCapAndRelease(t *testing.T) {
	s := tcpPolicySpec(t, `{"name":"cap","kind":"tcp","listen":"127.0.0.1:0","tcpMaxConnections":2,"tcpIdleSeconds":2}`)
	s.Target = liveBytesEchoTarget(t, false)
	budget := make(chan struct{}, 128)
	f, e := newForward(s, budget)
	if e != nil {
		t.Fatal(e)
	}
	defer f.close()
	f.start()
	exchange := func(c net.Conn) error {
		c.SetDeadline(time.Now().Add(time.Second))
		if _, e := c.Write([]byte("x")); e != nil {
			return e
		}
		b := make([]byte, 1)
		_, e := io.ReadFull(c, b)
		return e
	}
	dial := func() net.Conn {
		c, e := net.Dial("tcp4", f.address())
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	a, b := dial(), dial()
	if e = exchange(a); e != nil {
		t.Fatal(e)
	}
	if e = exchange(b); e != nil {
		t.Fatal(e)
	}
	rejected := dial()
	if e = exchange(rejected); e == nil {
		t.Fatal("third TCP session reached target despite configured cap2")
	}
	rejected.Close()
	a.Close()
	deadline := time.Now().Add(time.Second)
	for len(budget) > 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	c := dial()
	if e = exchange(c); e != nil {
		t.Fatal("released slot not reusable", e)
	}
}
func TestTCPResourcePolicyActualIdle(t *testing.T) {
	s := tcpPolicySpec(t, `{"name":"idle","kind":"tcp","listen":"127.0.0.1:0","tcpIdleSeconds":1}`)
	s.Target = liveBytesEchoTarget(t, false)
	budget := make(chan struct{}, 128)
	f, e := newForward(s, budget)
	if e != nil {
		t.Fatal(e)
	}
	defer f.close()
	f.start()
	c, e := net.Dial("tcp4", f.address())
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	start := time.Now()
	for time.Since(start) < 1500*time.Millisecond {
		c.SetDeadline(time.Now().Add(time.Second))
		c.Write([]byte("x"))
		b := make([]byte, 1)
		if _, e = io.ReadFull(c, b); e != nil {
			t.Fatal("active connection expired", e)
		}
		time.Sleep(200 * time.Millisecond)
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	b := make([]byte, 1)
	_, e = c.Read(b)
	if n, ok := e.(net.Error); e == nil || ok && n.Timeout() {
		t.Fatal("configured idle did not close", e)
	}
}

func TestTCPResourcePolicyValidation(t *testing.T) {
	s := Spec{Name: "validation", Listen: "127.0.0.1:34567", Target: "127.0.0.1:34568"}
	for _, kind := range []string{"", "tcp", "http", "static", "udp", "ddns", "stun", "certificate", "ipdb", "wol", "unknown"} {
		for _, pair := range [][2]int{{-1, 0}, {65, 0}, {0, -1}, {0, 301}, {2, 3}, {64, 60}, {0, 0}} {
			t.Run(kind+"/"+fmt.Sprint(pair), func(t *testing.T) {
				v := s
				v.Kind = kind
				v.TCPMaxConnections = pair[0]
				v.TCPIdleSeconds = pair[1]
				e := validate(v)
				invalid := pair[0] < 0 || pair[0] > 64 || pair[1] < 0 || pair[1] > 300 || (kind != "" && kind != "tcp") && (pair[0] != 0 || pair[1] != 0)
				if invalid {
					code(t, e, "tcp_policy_invalid")
				} else if kind == "" || kind == "tcp" {
					if e != nil {
						t.Fatal(e)
					}
				}
			})
		}
	}
	for _, raw := range []string{`{"tcpMaxConnections":null}`, `{"tcpIdleSeconds":null}`, `{"tcpMaxConnections":1.5}`, `{"tcpIdleSeconds":"2"}`, `{"tcpIdleSeconds":true}`, `{"tcpIdleSeconds":2,"tcpIdleSeconds":3}`, `{"TCPIdleSeconds":2}`} {
		if e := json.Unmarshal([]byte(raw), &Spec{}); e == nil {
			t.Fatalf("invalid JSON accepted: %s", raw)
		}
	}
}

func TestTCPResourcePolicyWorkflowPersistenceAndStop(t *testing.T) {
	g := openTest(t)
	s := spec(t)
	s.Kind = "tcp"
	s.Enabled = false
	applyForwardingSpec(t, g, s, "policy-default")
	policyFixture(t, g, "default-control")
	s.TCPMaxConnections = 2
	s.TCPIdleSeconds = 2
	s.Enabled = true
	applyForwardingSpec(t, g, s, "policy-enable")
	if g.state.Schema != 2 {
		t.Fatal("ordinary schema changed", g.state.Schema)
	}
	policyFixture(t, g, "current-policy")
	for _, enabled := range []bool{true, false} {
		v := s
		v.Enabled = enabled
		v.TCPIdleSeconds = 3
		_, e := g.Preview(owner, v)
		code(t, e, "tcp_policy_change_requires_stop")
	}
	viewer := owner
	viewer.Role = "viewer"
	if _, e := g.Preview(viewer, s); e == nil {
		t.Fatal("viewer policy preview")
	}
	other := owner
	other.Scoped = true
	other.ServiceNames = map[string]bool{"other": true}
	if _, e := g.Preview(other, s); e == nil {
		t.Fatal("out-of-scope policy preview")
	}
	s.Enabled = false
	applyForwardingSpec(t, g, s, "policy-stop")
	s.TCPMaxConnections = 0
	s.TCPIdleSeconds = 0
	applyForwardingSpec(t, g, s, "policy-default-again")
	policyFixture(t, g, "history-policy")
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	if reopened.state.Schema != 2 || reopened.state.Services[0].TCPMaxConnections != 0 {
		t.Fatal("reopen changed default/schema")
	}
	found := false
	for _, snap := range reopened.state.Snapshots {
		for _, old := range snap.Services {
			if old.TCPMaxConnections == 2 && old.TCPIdleSeconds == 2 {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("history lost policy")
	}
	// Explicit default fields are metadata, not a runtime-policy change. Pure
	// stop compares effective defaults but must retain exact persisted fields.
	s.TCPMaxConnections = 64
	s.TCPIdleSeconds = 60
	s.Enabled = true
	applyForwardingSpec(t, reopened, s, "policy-explicit-default")
	request := s
	request.TCPMaxConnections = 0
	request.TCPIdleSeconds = 0
	request.Enabled = false
	p, e := reopened.Preview(owner, request)
	if e != nil {
		t.Fatal(e)
	}
	if p.After.TCPMaxConnections != 64 || p.After.TCPIdleSeconds != 60 {
		t.Fatal("pure stop lost exact fields", p.After)
	}
	j, e := reopened.Execute(owner, p.ID, "policy-exact-stop")
	if e != nil || j.Status != "succeeded" {
		t.Fatal(e, j)
	}
	policyFixture(t, reopened, "explicit-default")
}
func policyFixture(t *testing.T, g *Gateway, name string) {
	t.Helper()
	if dir := os.Getenv("HAPPY_TCP_POLICY_FIXTURES"); dir != "" {
		if e := os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
		raw, e := os.ReadFile(g.path)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(dir, name+".json"), raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
}

func TestTCPResourcePolicyCrossFamilyGlobalBudgetAndHotTarget(t *testing.T) {
	g := openTest(t)
	if cap(g.connectionBudget) != 128 {
		t.Fatal("global budget changed")
	}
	// A small shared budget makes both local and global refusal observable with
	// owned real sockets; production global capacity is separately asserted128.
	budget := make(chan struct{}, 3)
	var forwards []*forward
	var clients []net.Conn
	defer func() {
		for _, c := range clients {
			c.Close()
		}
		for _, f := range forwards {
			f.close()
		}
		if len(budget) != 0 {
			t.Error("budget leaked", len(budget))
		}
	}()
	exchange := func(c net.Conn) error {
		c.SetDeadline(time.Now().Add(time.Second))
		if _, e := c.Write([]byte("p")); e != nil {
			return e
		}
		b := make([]byte, 1)
		_, e := io.ReadFull(c, b)
		return e
	}
	for _, listen6 := range []bool{false, true} {
		s := Spec{Name: fmt.Sprint(listen6), Kind: "tcp", Listen: forwardingFamilyAddress(listen6), Target: liveBytesEchoTarget(t, !listen6), TCPMaxConnections: 2, TCPIdleSeconds: 5}
		f, e := newForward(s, budget)
		if e != nil {
			t.Fatal(e)
		}
		forwards = append(forwards, f)
		f.start()
	}
	dial := func(i int) net.Conn {
		c, e := net.Dial("tcp", forwards[i].address())
		if e != nil {
			t.Fatal(e)
		}
		clients = append(clients, c)
		return c
	}
	for _, i := range []int{0, 0, 1} {
		if e := exchange(dial(i)); e != nil {
			t.Fatal(e)
		}
	}
	if e := exchange(dial(1)); e == nil {
		t.Fatal("shared global budget bypass")
	}
	waitPassive(t, forwards[1].forwardingObservation(), func(d ForwardingDiagnostic) bool { return d.TCP.GlobalRejected == 1 })
	clients[0].Close()
	deadline := time.Now().Add(time.Second)
	for len(budget) > 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if e := exchange(dial(1)); e != nil {
		t.Fatal("shared slot not released", e)
	}
	old := forwards[0].spec
	old.Target = liveBytesEchoTarget(t, true)
	forwards[0].setSpec(old)
	if e := exchange(clients[1]); e != nil {
		t.Fatal("hot target dropped captured old policy", e)
	}
}

func TestTCPResourcePolicyApprovalAndFailurePersistence(t *testing.T) {
	for _, fault := range []string{"cancel", "stale", "listen", "save-before", "save-after"} {
		t.Run(fault, func(t *testing.T) {
			g := openTest(t)
			s := spec(t)
			s.Enabled = false
			s.TCPMaxConnections = 2
			s.TCPIdleSeconds = 3
			applyForwardingSpec(t, g, s, "seed")
			next := s
			next.Enabled = true
			next.TCPMaxConnections = 3
			p, e := g.Preview(owner, next)
			if e != nil {
				t.Fatal(e)
			}
			if p.After.TCPMaxConnections != 3 || p.After.TCPIdleSeconds != 3 || p.Digest != digest(p.After) {
				t.Fatal("approval lost exact policy")
			}
			switch fault {
			case "cancel":
				if e = g.Cancel(owner, p.ID); e != nil {
					t.Fatal(e)
				}
				_, e = g.Execute(owner, p.ID, "cancelled")
				code(t, e, "cancelled")
			case "stale":
				other := s
				other.TCPIdleSeconds = 4
				applyForwardingSpec(t, g, other, "intervening")
				_, e = g.Execute(owner, p.ID, "stale")
				code(t, e, "config_conflict")
			case "listen":
				l, e := net.Listen("tcp4", s.Listen)
				if e != nil {
					t.Fatal(e)
				}
				defer l.Close()
				j, e := g.Execute(owner, p.ID, "bind")
				if e != nil || j.Code != "listen_failed" {
					t.Fatal(j, e)
				}
			default:
				g.writer = &failingWriter{path: g.path, at: 2, after: fault == "save-after"}
				_, e = g.Execute(owner, p.ID, fault)
				code(t, e, "outcome_unknown")
				if !g.state.WriteBlocked {
					t.Fatal("uncertain write not fenced")
				}
			}
			persisted, e := load(g.path)
			if e != nil {
				t.Fatal("policy persistence became unreadable", e)
			}
			if persisted.Schema != 2 {
				t.Fatal("policy rewrote schema")
			}
			wantLimit, wantIdle, wantEnabled := 2, 3, false
			if fault == "stale" {
				wantIdle = 4
			}
			if fault == "save-after" {
				wantLimit, wantEnabled = 3, true
			}
			for _, v := range persisted.Services {
				if v.TCPMaxConnections != wantLimit || v.TCPIdleSeconds != wantIdle || v.Enabled != wantEnabled {
					t.Fatal("persisted outcome lost exact policy", fault, v)
				}
			}
		})
	}
}

func TestTCPResourcePolicyEnrolledCodecFixtures(t *testing.T) {
	// Synthetic existing account state passed through the production serializer,
	// not a claim that local enrollment/custody works in this environment.
	base := transferDiskFixture(t, 3)
	base.Version = 1
	base.AppliedVersion = 1
	s := Spec{Name: "enrolled", Kind: "tcp", Listen: "127.0.0.1:34567", Target: "127.0.0.1:34568"}
	for _, kind := range []string{"default", "current", "history"} {
		t.Run(kind, func(t *testing.T) {
			state := clone(base)
			v := s
			if kind != "default" {
				v.TCPMaxConnections = 2
				v.TCPIdleSeconds = 3
			}
			state.Services = []Spec{v}
			if kind == "history" {
				state.Services = []Spec{s}
				state.Snapshots = []ConfigSnapshot{{Version: 0, Services: []Spec{v}}}
			}
			p := filepath.Join(t.TempDir(), "state.json")
			if e := save(p, state); e != nil {
				t.Fatal(e)
			}
			loaded, e := load(p)
			if e != nil || loaded.Schema != 3 || loaded.Identity == nil {
				t.Fatal("existing enrolled codec changed", e)
			}
			if dir := os.Getenv("HAPPY_TCP_POLICY_FIXTURES"); dir != "" {
				raw, e := os.ReadFile(p)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(filepath.Join(dir, "enrolled-synthetic-"+kind+".json"), raw, 0600); e != nil {
					t.Fatal(e)
				}
			}
		})
	}
}

func TestTCPResourcePolicyEquivalentActiveEditPreservesConnections(t *testing.T) {
	g := openTest(t)
	s := spec(t)
	applyForwardingSpec(t, g, s, "default-active")
	f := g.forwards[s.Name]
	c, e := net.Dial("tcp4", s.Listen)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	exchange := func() {
		t.Helper()
		c.SetDeadline(time.Now().Add(time.Second))
		c.Write([]byte("same"))
		b := make([]byte, 4)
		if _, e := io.ReadFull(c, b); e != nil || string(b) != "same" {
			t.Fatal("equivalent edit dropped connection", e)
		}
	}
	exchange()
	s.TCPMaxConnections = 64
	s.TCPIdleSeconds = 60
	applyForwardingSpec(t, g, s, "default-explicit-active")
	exchange()
	if g.forwards[s.Name] != f || cap(f.l.(*cappedListener).local) != 64 || len(g.connectionBudget) != 1 {
		t.Fatal("equivalent policy replaced runtime or budget")
	}
	s.Target = liveBytesEchoTarget(t, true)
	applyForwardingSpec(t, g, s, "same-policy-new-target")
	exchange()
}
func TestTCPResourcePolicyExplicitDefaultFixtures(t *testing.T) {
	g := openTest(t)
	s := spec(t)
	s.Enabled = false
	s.TCPMaxConnections = 64
	s.TCPIdleSeconds = 60
	applyForwardingSpec(t, g, s, "explicit-only")
	policyFixture(t, g, "explicit-current-only")
	s.TCPMaxConnections = 0
	s.TCPIdleSeconds = 0
	applyForwardingSpec(t, g, s, "explicit-history")
	policyFixture(t, g, "explicit-history-only")
}

func TestTCPResourcePolicyPrivateBoundaryUnchanged(t *testing.T) {
	s := privateSpec()
	s.TCPMaxConnections = 2
	s.TCPIdleSeconds = 3
	if e := validate(s); e != nil {
		t.Fatal("existing private-v1 policy rejected", e)
	}
	for _, change := range []func(*Spec){func(v *Spec) { v.Network = nil }, func(v *Spec) { v.Listen = "0.0.0.0:18080" }, func(v *Spec) { v.Listen = "[fd00::1]:18080" }, func(v *Spec) { v.Target = "[fd00::2]:19090" }, func(v *Spec) { v.Network.SourceCIDRs = []string{"0.0.0.0/0"} }} {
		v := copySpec(s)
		change(&v)
		if validate(v) == nil {
			t.Fatal("TCP resource fields expanded network authority", v)
		}
	}
}
