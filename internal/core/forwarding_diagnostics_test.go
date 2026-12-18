package core

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// The public contract is inspected through its real JSON projection so the
// missing feature produces an assertion failure, not a missing-symbol error.
func forwardingView(t *testing.T, g *Gateway, p Principal, name string) map[string]any {
	t.Helper()
	s, err := g.Snapshot(p)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if err = json.Unmarshal(b, &value); err != nil {
		t.Fatal(err)
	}
	all, _ := value["forwardingDiagnostics"].(map[string]any)
	d, _ := all[name].(map[string]any)
	return d
}
func waitForwardingView(t *testing.T, g *Gateway, name string, predicate func(map[string]any) bool) map[string]any {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		d := forwardingView(t, g, owner, name)
		if predicate(d) {
			return d
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("forwarding observation did not reach expected condition")
	return nil
}
func applyForwardingSpec(t *testing.T, g *Gateway, s Spec, key string) {
	t.Helper()
	p, err := g.Preview(owner, s)
	if err != nil {
		t.Fatal(err)
	}
	j, err := g.Execute(owner, p.ID, key)
	if err != nil || j.Status != "succeeded" {
		t.Fatalf("apply: %v %+v", err, j)
	}
}
func TestForwardingDiagnosticsTCPObservedHalfClose(t *testing.T) {
	g := openTest(t)
	s := spec(t)
	applyForwardingSpec(t, g, s, "diag-tcp-create")
	d := forwardingView(t, g, owner, s.Name)
	if d == nil {
		t.Fatal("missing passive TCP diagnostics for current listener")
	}
	if d["version"] != float64(1) || d["protocol"] != "tcp" || d["code"] != "no_traffic" || d["instance"] == "" {
		t.Fatalf("initial projection: %#v", d)
	}
	c, err := net.DialTimeout("tcp4", s.Listen, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	if _, err = c.Write([]byte("passive")); err != nil {
		t.Fatal(err)
	}
	if err = c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "passive" {
		t.Fatalf("half close %q %v", got, err)
	}
	d = waitForwardingView(t, g, s.Name, func(d map[string]any) bool {
		v, _ := d["tcp"].(map[string]any)
		return v["active"] == float64(0) && v["bytesToClient"] == float64(7)
	})
	v := d["tcp"].(map[string]any)
	if v["accepted"] != float64(1) || v["connected"] != float64(1) || v["bytesToTarget"] != float64(7) || v["dialFailures"] != float64(0) || v["transferFailures"] != float64(0) {
		t.Fatalf("TCP projection: %#v", v)
	}
	encoded, _ := json.Marshal(d)
	if strings.Contains(string(encoded), s.Target) || strings.Contains(string(encoded), s.Listen) || strings.Contains(string(encoded), "passive") {
		t.Fatal("diagnostic leaked endpoints/payload")
	}
}
func TestForwardingDiagnosticsUDPObservedAndSenderLimit(t *testing.T) {
	up, _ := udpFixture(t)
	g := openTest(t)
	s := udpSpec(t, up.LocalAddr().String())
	applyForwardingSpec(t, g, s, "diag-udp-create")
	d := forwardingView(t, g, owner, s.Name)
	if d == nil {
		t.Fatal("missing passive UDP diagnostics for current relay")
	}
	c := udpClient(t, s.Listen)
	udpEcho(t, c, []byte("datagram"))
	d = waitForwardingView(t, g, s.Name, func(d map[string]any) bool { v, _ := d["udp"].(map[string]any); return v["replied"] == float64(1) })
	v := d["udp"].(map[string]any)
	if d["protocol"] != "udp" || v["received"] != float64(1) || v["forwarded"] != float64(1) || v["active"] != float64(1) || v["bytesToTarget"] != float64(8) || v["bytesToClient"] != float64(8) {
		t.Fatalf("UDP projection: %#v", d)
	}
	// This is rejected by the real IPv4 sender, not by the relay. Retained
	// oversize diagnostics are defensive and are not fabricated via a test hook.
	if _, err := c.Write(make([]byte, 65508)); err == nil {
		t.Fatal("IPv4 sender accepted an impossible payload")
	}
	udpEcho(t, c, make([]byte, 65507))
	d = waitForwardingView(t, g, s.Name, func(d map[string]any) bool { v, _ := d["udp"].(map[string]any); return v["replied"] == float64(2) })
	v = d["udp"].(map[string]any)
	if v["received"] != float64(2) || v["forwarded"] != float64(2) || v["bytesToTarget"] != float64(65515) || v["bytesToClient"] != float64(65515) || v["oversized"] != float64(0) || v["replyOversized"] != float64(0) {
		t.Fatalf("full-size/sender-limit projection: %#v", d)
	}
	d = waitForwardingView(t, g, s.Name, func(d map[string]any) bool { v, _ := d["udp"].(map[string]any); return v["active"] == float64(0) })
	v = d["udp"].(map[string]any)
	if v["readFailures"] != float64(0) {
		t.Fatal("idle classified as failure", v)
	}
}
func TestForwardingDiagnosticsScopedReadAndGeneration(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "state.json")
	g, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	s := spec(t)
	applyForwardingSpec(t, g, s, "diag-scope-create")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	d := forwardingView(t, g, owner, s.Name)
	if d == nil {
		t.Fatal("missing diagnostic")
	}
	state, _ := g.Snapshot(owner)
	scoped := Principal{Actor: "scoped-viewer", Session: "read-session", Role: "viewer", Scoped: true, ServiceNames: map[string]bool{}}
	if denied := forwardingView(t, g, scoped, s.Name); denied != nil {
		t.Fatal("scope leaked diagnostics")
	}
	for i := 0; i < 3; i++ {
		if forwardingView(t, g, owner, s.Name) == nil {
			t.Fatal("read lost projection")
		}
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	next, _ := g.Snapshot(owner)
	if string(before) != string(after) || next.Version != state.Version || len(next.Jobs) != len(state.Jobs) {
		t.Fatal("observation persisted or changed configuration")
	}
	first := d["instance"]
	s.Enabled = false
	applyForwardingSpec(t, g, s, "diag-scope-stop")
	if forwardingView(t, g, owner, s.Name) != nil {
		t.Fatal("stopped diagnostic retained")
	}
	s.Enabled = true
	applyForwardingSpec(t, g, s, "diag-scope-start")
	d = forwardingView(t, g, owner, s.Name)
	if d == nil || d["instance"] == first || d["code"] != "no_traffic" {
		t.Fatal("new run did not reset generation", d)
	}
}

func waitPassive(t *testing.T, d *forwardingObservation, predicate func(ForwardingDiagnostic) bool) ForwardingDiagnostic {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		v := d.snapshot()
		if predicate(v) {
			return v
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("passive observation condition not reached")
	return ForwardingDiagnostic{}
}
func TestForwardingDiagnosticsCounterBoundsAndCopies(t *testing.T) {
	for _, protocol := range []string{"tcp", "udp"} {
		d := newForwardingObservation(protocol)
		d.update("traffic_observed", func(v *ForwardingDiagnostic) {
			var n *uint64
			if v.TCP != nil {
				n = &v.TCP.BytesToClient
			} else {
				n = &v.UDP.BytesToClient
			}
			*n = forwardingCounterMax - 1
			forwardingAdd(n, 10)
			forwardingAdd(n, ^uint64(0))
		})
		v := d.snapshot()
		if protocol == "tcp" {
			if v.TCP.BytesToClient != 9007199254740991 {
				t.Fatal(v)
			}
			v.TCP.BytesToClient = 0
			if d.snapshot().TCP.BytesToClient == 0 {
				t.Fatal("TCP alias")
			}
		} else {
			if v.UDP.BytesToClient != 9007199254740991 {
				t.Fatal(v)
			}
			v.UDP.BytesToClient = 0
			if d.snapshot().UDP.BytesToClient == 0 {
				t.Fatal("UDP alias")
			}
		}
		d.stop()
		before := d.snapshot()
		d.update("dial_failed", func(v *ForwardingDiagnostic) { t.Fatal("retired callback executed") })
		after := d.snapshot()
		if before.Code != after.Code || !before.At.Equal(after.At) {
			t.Fatal("retired observation changed")
		}
	}
}
func TestForwardingDiagnosticsTCPEpochAndDialFailure(t *testing.T) {
	s := Spec{Name: "epoch", Kind: "tcp", Listen: "127.0.0.1:0", Target: echo(t), Enabled: true}
	f, err := newForward(s, make(chan struct{}, 4))
	if err != nil {
		t.Fatal(err)
	}
	defer f.close()
	f.start()
	c, err := net.DialTimeout("tcp4", f.address(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	old := f.forwardingObservation()
	waitPassive(t, old, func(v ForwardingDiagnostic) bool { return v.TCP.Connected == 1 })
	s.Target = "127.0.0.1:0" // no usable destination port; cannot contact a foreign service.
	f.setSpec(s)
	current := f.forwardingObservation()
	if old == current || old.snapshot().Instance == current.snapshot().Instance {
		t.Fatal("generation not replaced")
	}
	c.Write([]byte("old"))
	c.(*net.TCPConn).CloseWrite()
	body, err := io.ReadAll(c)
	if err != nil || string(body) != "old" {
		t.Fatalf("old session changed target: %q %v", body, err)
	}
	waitPassive(t, old, func(v ForwardingDiagnostic) bool { return v.TCP.Active == 0 && v.TCP.BytesToClient == 3 })
	if v := current.snapshot(); v.TCP.Accepted != 0 || v.TCP.BytesToClient != 0 || v.Code != "no_traffic" {
		t.Fatal("old work contaminated new epoch", v)
	}
	next, err := net.DialTimeout("tcp4", f.address(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	next.SetReadDeadline(time.Now().Add(time.Second))
	io.ReadAll(next)
	v := waitPassive(t, current, func(v ForwardingDiagnostic) bool { return v.TCP.DialFailures == 1 && v.TCP.Active == 0 })
	if v.Code != "dial_failed" || v.TCP.Accepted != 1 || v.TCP.Connected != 0 {
		t.Fatal("dial failure meaning", v)
	}
	f.close()
	if current.snapshot().Code != "dial_failed" {
		t.Fatal("admin close recorded as listener error")
	}
}
func TestForwardingDiagnosticsTCPAdmissionReasons(t *testing.T) {
	for _, reason := range []string{"source_rejected", "local_budget_rejected", "global_budget_rejected"} {
		t.Run(reason, func(t *testing.T) {
			s := Spec{Name: "reject", Kind: "tcp", Listen: "127.0.0.1:0", Target: "127.0.0.1:0", Enabled: true}
			budget := make(chan struct{}, 1)
			if reason == "source_rejected" {
				s.Network = &NetworkPolicy{SourceCIDRs: []string{}}
			}
			if reason == "global_budget_rejected" {
				budget = make(chan struct{})
			}
			f, err := newForward(s, budget)
			if err != nil {
				t.Fatal(err)
			}
			defer f.close()
			if reason == "local_budget_rejected" {
				f.l.(*cappedListener).local = make(chan struct{})
			}
			f.start()
			c, err := net.DialTimeout("tcp4", f.address(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetReadDeadline(time.Now().Add(time.Second))
			b, err := io.ReadAll(c)
			if err != nil || len(b) != 0 {
				t.Fatal("connection not rejected", err)
			}
			v := waitPassive(t, f.forwardingObservation(), func(v ForwardingDiagnostic) bool { return v.Code == reason })
			if v.TCP.Accepted != 0 || v.TCP.Connected != 0 || v.TCP.Active != 0 || v.TCP.SourceRejected+v.TCP.LocalRejected+v.TCP.GlobalRejected != 1 || len(budget) != 0 {
				t.Fatal("rejection accounting/budget", v)
			}
		})
	}
}
func TestForwardingDiagnosticsUDPAdmissionReasons(t *testing.T) {
	for _, reason := range []string{"source_rejected", "session_budget_rejected", "global_budget_rejected"} {
		t.Run(reason, func(t *testing.T) {
			up, _ := udpFixture(t)
			s := Spec{Name: "reject", Kind: "udp", Listen: "127.0.0.1:0", Target: up.LocalAddr().String(), UDPMaxSessions: 1, Enabled: true}
			budget := make(chan struct{}, 2)
			if reason == "source_rejected" {
				s.Network = &NetworkPolicy{SourceCIDRs: []string{}}
			}
			if reason == "global_budget_rejected" {
				budget = make(chan struct{})
			}
			f, err := newForward(s, budget)
			if err != nil {
				t.Fatal(err)
			}
			defer f.close()
			f.start()
			if reason == "session_budget_rejected" {
				first := udpClient(t, f.address())
				udpEcho(t, first, []byte("held"))
				// An echo can reach the first client before the reply goroutine
				// records it. Settle the first traffic observation before
				// checking the second client's rejection as the latest reason.
				waitPassive(t, f.forwardingObservation(), func(v ForwardingDiagnostic) bool {
					return v.UDP.Forwarded == 1 && v.UDP.Replied == 1 && v.UDP.Active == 1
				})
			}
			c := udpClient(t, f.address())
			if _, err = c.Write([]byte("reject")); err != nil {
				t.Fatal(err)
			}
			v := waitPassive(t, f.forwardingObservation(), func(v ForwardingDiagnostic) bool { return v.Code == reason })
			if v.UDP.SourceRejected+v.UDP.SessionRejected+v.UDP.GlobalRejected != 1 {
				t.Fatal("wrong rejection accounting", v)
			}
			if reason != "session_budget_rejected" && (v.UDP.Forwarded != 0 || v.UDP.Active != 0) {
				t.Fatal("rejected datagram forwarded", v)
			}
			f.close()
			if len(budget) != 0 || f.forwardingObservation().snapshot().UDP.Active != 0 {
				t.Fatal("close leaked association/budget")
			}
		})
	}
}
func TestForwardingDiagnosticsRuntimeOnlyStorage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := load(path)
	if err != nil {
		t.Fatal(err)
	}
	s.ForwardingDiagnostics = map[string]ForwardingDiagnostic{"synthetic": newForwardingObservation("tcp").snapshot()}
	encoded, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "forwardingDiagnostics") {
		t.Fatal("disk encoder serialized runtime observations")
	}
	if err = save(path, s); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "forwardingDiagnostics") {
		t.Fatal("runtime diagnostics persisted")
	}
	var disk map[string]any
	if err = json.Unmarshal(raw, &disk); err != nil {
		t.Fatal(err)
	}
	disk["forwardingDiagnostics"] = map[string]any{"injected": map[string]any{"protocol": "tcp", "version": 1}}
	raw, err = json.Marshal(disk)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	_, err = load(path)
	code(t, err, "invalid_state")
	g := openTest(t)
	state, err := g.Snapshot(owner)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"forwardingDiagnostics":{}`) {
		t.Fatal("empty current map indistinguishable from old server", string(raw))
	}
}
func TestForwardingDiagnosticsConcurrentSnapshotAndClose(t *testing.T) {
	for _, protocol := range []string{"tcp", "udp"} {
		t.Run(protocol, func(t *testing.T) {
			target := ""
			if protocol == "udp" {
				up, _ := udpFixture(t)
				target = up.LocalAddr().String()
			} else {
				target = echo(t)
			}
			f, err := newForward(Spec{Name: "close", Kind: protocol, Listen: "127.0.0.1:0", Target: target, Enabled: true}, make(chan struct{}, 8))
			if err != nil {
				t.Fatal(err)
			}
			defer f.close()
			f.start()
			var group sync.WaitGroup
			for i := 0; i < 4; i++ {
				group.Add(1)
				go func() {
					defer group.Done()
					c, err := net.DialTimeout(protocol+"4", f.address(), time.Second)
					if err != nil {
						return
					}
					defer c.Close()
					c.SetDeadline(time.Now().Add(time.Second))
					c.Write([]byte("race"))
					b := make([]byte, 4)
					c.Read(b)
				}()
			}
			group.Add(1)
			go func() {
				defer group.Done()
				for i := 0; i < 100; i++ {
					f.forwardingObservation().snapshot()
				}
			}()
			f.close()
			group.Wait()
			v := waitPassive(t, f.forwardingObservation(), func(v ForwardingDiagnostic) bool {
				if v.TCP != nil {
					return v.TCP.Active == 0
				}
				return v.UDP.Active == 0
			})
			if v.Code == "listener_failed" {
				t.Fatal("administrative close misclassified")
			}
		})
	}
}
