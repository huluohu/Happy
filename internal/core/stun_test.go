package core

import (
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/testfixture"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func stunProfile(t *testing.T, g *Gateway, server string, enabled bool) Spec {
	t.Helper()
	s := Spec{Kind: "stun", Name: "alpha", Enabled: enabled, STUN: &STUNConfig{Server: server, TimeoutMS: 1500, Attempts: 2}}
	plan, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.Execute(owner, plan.ID, NewID())
	if e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	return s
}
func awaitSTUN(t *testing.T, g *Gateway, p Principal, id string) Job {
	t.Helper()
	until := time.Now().Add(4 * time.Second)
	for time.Now().Before(until) {
		j, e := g.ReadSTUNProbe(p, id)
		if e != nil {
			t.Fatal(e)
		}
		if j.Status != "running" {
			return j
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("probe did not settle")
	return Job{}
}
func TestSTUNPassiveConfigurationActualBindingAndSingleApproval(t *testing.T) {
	peer, e := testfixture.NewSTUNPeer("udp4")
	if e != nil {
		t.Fatal(e)
	}
	defer peer.Close()
	g := openTest(t)
	s := stunProfile(t, g, peer.Address(), false)
	if peer.Requests() != 0 || g.runtime[s.Name] != "stopped" {
		t.Fatal("disabled contacted")
	}
	s.Enabled = true
	plan, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, plan.ID, NewID()); e != nil {
		t.Fatal(e)
	}
	if peer.Requests() != 0 || g.runtime[s.Name] != "stun_configured" {
		t.Fatal("configuration contacted")
	}
	plan, e = g.PreviewSTUNProbe(owner, s.Name)
	if e != nil || peer.Requests() != 0 {
		t.Fatal(plan, e)
	}
	if _, e = g.Execute(owner, plan.ID, "wrong-executor"); e == nil {
		t.Fatal("probe treated as config")
	}
	version, snapshots := g.state.Version, len(g.state.Snapshots)
	j, e := g.ExecuteSTUNProbe(owner, plan.ID, "wire-once")
	if e != nil || j.Status != "running" {
		t.Fatal(j, e)
	}
	terminal := awaitSTUN(t, g, owner, j.ID)
	if terminal.Status != "succeeded" || terminal.STUN == nil || terminal.STUN.Scope != "loopback-only" {
		t.Fatal(terminal)
	}
	mapped, e := netip.ParseAddrPort(terminal.STUN.Mapped)
	if e != nil || !mapped.Addr().IsLoopback() || mapped.Port() == 0 {
		t.Fatal(mapped, e)
	}
	replay, e := g.ExecuteSTUNProbe(owner, plan.ID, "wire-once")
	if e != nil || replay.ID != terminal.ID || peer.Requests() != 1 {
		t.Fatal(replay, e, peer.Requests())
	}
	if _, e = g.ExecuteSTUNProbe(owner, plan.ID, "different-key"); e == nil {
		t.Fatal("approval replayed")
	}
	if g.state.Version != version || len(g.state.Snapshots) != snapshots {
		t.Fatal("observation changed config")
	}
	viewer := Principal{Actor: "viewer", Session: "view", Role: "viewer", ServiceNames: map[string]bool{s.Name: true}}
	if _, e = g.ReadSTUNProbe(viewer, j.ID); e != nil {
		t.Fatal(e)
	}
	viewer.ServiceNames = map[string]bool{"other": true}
	if _, e = g.ReadSTUNProbe(viewer, j.ID); e == nil {
		t.Fatal("foreign result exposed")
	}
	public, e := g.PublicState(owner)
	if e != nil {
		t.Fatal(e)
	}
	if public.Jobs[len(public.Jobs)-1].Actor != terminal.Actor {
		t.Fatal("actor projection inconsistent between state/result")
	}
	raw, _ := json.Marshal(terminal)
	if strings.Contains(string(raw), "wire-once") || strings.Contains(string(raw), "transactionId") {
		t.Fatal("private data exposed")
	}
}
func TestSTUNCancelAndDisablePreventLaterPackets(t *testing.T) {
	peer, e := testfixture.NewSTUNPeer("udp4")
	if e != nil {
		t.Fatal(e)
	}
	defer peer.Close()
	peer.SetMode("drop")
	g := openTest(t)
	s := stunProfile(t, g, peer.Address(), true)
	for _, stop := range []bool{false, true} {
		plan, e := g.PreviewSTUNProbe(owner, s.Name)
		if e != nil {
			t.Fatal(e)
		}
		j, e := g.ExecuteSTUNProbe(owner, plan.ID, NewID())
		if e != nil {
			t.Fatal(e)
		}
		deadline := time.Now().Add(time.Second)
		before := peer.Requests()
		for peer.Requests() == before && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if stop {
			s.Enabled = false
			plan, e = g.Preview(owner, s)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = g.Execute(owner, plan.ID, NewID()); e != nil {
				t.Fatal(e)
			}
		} else if e = g.CancelSTUNProbe(owner, j.ID); e != nil {
			t.Fatal(e)
		}
		done := awaitSTUN(t, g, owner, j.ID)
		if done.Status != "failed" || done.STUN != nil || (done.Code != "stun_cancelled" && done.Code != "stun_config_changed") {
			t.Fatal(done)
		}
		count := peer.Requests()
		time.Sleep(550 * time.Millisecond)
		if peer.Requests() != count {
			t.Fatal("packet after stop")
		}
	}
}

func TestSTUNRejectsUnsafeConfigurationAndApprovalChanges(t *testing.T) {
	g := openTest(t)
	base := Spec{Kind: "stun", Name: "alpha", STUN: &STUNConfig{Server: "127.0.0.1:3478", TimeoutMS: 1000, Attempts: 2}}
	for _, endpoint := range []string{"stun.invalid:3478", "198.51.100.1:3478", "127.0.0.2:3478", "127.0.0.1:80", "127.0.0.1:03478"} {
		bad := copySpec(base)
		bad.STUN.Server = endpoint
		if _, e := g.Preview(owner, bad); e == nil {
			t.Fatal("unsafe endpoint", endpoint)
		}
	}
	for _, modify := range []func(*Spec){func(s *Spec) { s.Listen = "127.0.0.1:9999" }, func(s *Spec) { s.Target = "127.0.0.1:9998" }, func(s *Spec) { s.STUN.Attempts = 4 }, func(s *Spec) { s.STUN.TimeoutMS = 499 }} {
		bad := copySpec(base)
		modify(&bad)
		if _, e := g.Preview(owner, bad); e == nil {
			t.Fatal("stray/invalid spec")
		}
	}
	g.managementPort = 3478
	if _, e := g.Preview(owner, base); e == nil {
		t.Fatal("management endpoint allowed")
	}
	g.managementPort = 0
	peer, e := testfixture.NewSTUNPeer("udp4")
	if e != nil {
		t.Fatal(e)
	}
	defer peer.Close()
	s := stunProfile(t, g, peer.Address(), true)
	plan, e := g.PreviewSTUNProbe(owner, s.Name)
	if e != nil {
		t.Fatal(e)
	}
	other := owner
	other.Session = "foreign"
	_, e = g.ExecuteSTUNProbe(other, plan.ID, "other-session")
	code(t, e, "approval_binding")
	if e = g.Cancel(owner, plan.ID); e != nil {
		t.Fatal(e)
	}
	_, e = g.ExecuteSTUNProbe(owner, plan.ID, "cancelled")
	code(t, e, "cancelled")
	plan, _ = g.PreviewSTUNProbe(owner, s.Name)
	g.now = func() time.Time { return time.Now().Add(3 * time.Minute) }
	_, e = g.ExecuteSTUNProbe(owner, plan.ID, "expired")
	code(t, e, "approval_expired")
	g.now = time.Now
	plan, _ = g.PreviewSTUNProbe(owner, s.Name)
	s.STUN.Attempts = 1
	p, _ := g.Preview(owner, s)
	if _, e = g.Execute(owner, p.ID, "config-change"); e != nil {
		t.Fatal(e)
	}
	_, e = g.ExecuteSTUNProbe(owner, plan.ID, "stale-version")
	code(t, e, "config_conflict")
	if peer.Requests() != 0 {
		t.Fatal("invalid approval caused traffic")
	}
}
func TestSTUNDurableIntentFailuresAndRestartNeverReplay(t *testing.T) {
	for _, at := range []int{1, 2} {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d-%t", at, after), func(t *testing.T) {
				peer, e := testfixture.NewSTUNPeer("udp4")
				if e != nil {
					t.Fatal(e)
				}
				defer peer.Close()
				path := filepath.Join(t.TempDir(), "state.json")
				g, e := Open(path)
				if e != nil {
					t.Fatal(e)
				}
				stunProfile(t, g, peer.Address(), true)
				plan, e := g.PreviewSTUNProbe(owner, "alpha")
				if e != nil {
					t.Fatal(e)
				}
				g.writer = &failingWriter{path: path, at: at, after: after}
				j, e := g.ExecuteSTUNProbe(owner, plan.ID, "durable-once")
				if at == 1 {
					code(t, e, "outcome_unknown")
					if peer.Requests() != 0 {
						t.Fatal("send before durable intent")
					}
				} else {
					if e != nil {
						t.Fatal(e)
					}
					done := awaitSTUN(t, g, owner, j.ID)
					if done.Status != "unknown" || done.STUN != nil {
						t.Fatal(done)
					}
				}
				g.Close()
				before := peer.Requests()
				reopened, e := Open(path)
				if e != nil {
					t.Fatal(e)
				}
				defer reopened.Close()
				if reopened.runtime["alpha"] != "stun_configured" || len(reopened.forwards) != 0 {
					t.Fatal("startup created forwarding listener", reopened.runtime, len(reopened.forwards))
				}
				time.Sleep(520 * time.Millisecond)
				if peer.Requests() != before {
					t.Fatal("restart replayed network")
				}
				if _, e = reopened.ExecuteSTUNProbe(owner, plan.ID, "new-key"); e == nil {
					t.Fatal("old approval restored")
				}
				if at == 2 || after {
					saved, e := reopened.ExecuteSTUNProbe(owner, plan.ID, "durable-once")
					if e != nil || saved.Status == "running" {
						t.Fatal(saved, e)
					}
				}
			})
		}
	}
}
func TestSTUNSingleProfileQuotaAndCloseJoins(t *testing.T) {
	peer, e := testfixture.NewSTUNPeer("udp4")
	if e != nil {
		t.Fatal(e)
	}
	defer peer.Close()
	peer.SetMode("drop")
	g := openTest(t)
	stunProfile(t, g, peer.Address(), true)
	p, _ := g.PreviewSTUNProbe(owner, "alpha")
	j, e := g.ExecuteSTUNProbe(owner, p.ID, "first-active")
	if e != nil {
		t.Fatal(e)
	}
	p, _ = g.PreviewSTUNProbe(owner, "alpha")
	_, e = g.ExecuteSTUNProbe(owner, p.ID, "second-active")
	code(t, e, "stun_busy")
	g.Close()
	before := peer.Requests()
	time.Sleep(550 * time.Millisecond)
	if peer.Requests() != before {
		t.Fatal("close left worker")
	}
	if len(g.stunActive) != 0 {
		t.Fatal("worker not joined", j.ID)
	}
}
func TestSTUNAdversarialPeerResultsAreBoundedAndSanitized(t *testing.T) {
	for _, mode := range []string{"malformed", "oversize", "auth", "redirect", "server-error", "integrity", "bad-fingerprint", "flood", "bare"} {
		t.Run(mode, func(t *testing.T) {
			peer, e := testfixture.NewSTUNPeer("udp4")
			if e != nil {
				t.Fatal(e)
			}
			defer peer.Close()
			peer.SetMode(mode)
			g := openTest(t)
			stunProfile(t, g, peer.Address(), true)
			p, _ := g.PreviewSTUNProbe(owner, "alpha")
			j, e := g.ExecuteSTUNProbe(owner, p.ID, "hostile-peer")
			if e != nil {
				t.Fatal(e)
			}
			done := awaitSTUN(t, g, owner, j.ID)
			if mode == "bare" {
				if done.Status != "succeeded" || done.STUN == nil || done.STUN.Fingerprint != "absent" {
					t.Fatal(done)
				}
			} else if done.Status != "failed" || done.STUN != nil || !validSTUNCode(done.Code) {
				t.Fatal(done)
			}
		})
	}
	bad := Job{Operation: stunProbeOperation, Status: "succeeded", Key: "secret", STUN: &STUNObservation{Scope: "loopback-only", Server: "127.0.0.1:3478", Mapped: "raw-secret", Fingerprint: "valid"}}
	clean := sanitizeSTUNJob(bad)
	if clean.Status != "unknown" || clean.STUN != nil || clean.Key != "" {
		t.Fatal(clean)
	}
}

func TestSTUNUnrelatedWriteFenceSettlesRunningReceipt(t *testing.T) {
	peer, e := testfixture.NewSTUNPeer("udp4")
	if e != nil {
		t.Fatal(e)
	}
	defer peer.Close()
	peer.SetMode("drop")
	g := openTest(t)
	stunProfile(t, g, peer.Address(), true)
	p, _ := g.PreviewSTUNProbe(owner, "alpha")
	j, e := g.ExecuteSTUNProbe(owner, p.ID, "concurrent-fence")
	if e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(time.Second)
	for peer.Requests() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	g.mu.Lock()
	g.state.WriteBlocked = true
	g.mu.Unlock()
	done := awaitSTUN(t, g, owner, j.ID)
	if done.Status != "unknown" || done.Code != "persistence_uncertain" || done.STUN != nil {
		t.Fatal(done)
	}
	if peer.Requests() != 1 {
		t.Fatal("packet after fence", peer.Requests())
	}
}

func TestSTUNGlobalQuotaAndProfileBound(t *testing.T) {
	peer, e := testfixture.NewSTUNPeer("udp4")
	if e != nil {
		t.Fatal(e)
	}
	defer peer.Close()
	peer.SetMode("drop")
	g := openTest(t)
	for i := 0; i < 8; i++ {
		s := Spec{Kind: "stun", Name: fmt.Sprintf("probe%d", i), Enabled: true, STUN: &STUNConfig{Server: peer.Address(), TimeoutMS: 3000, Attempts: 3}}
		p, e := g.Preview(owner, s)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = g.Execute(owner, p.ID, NewID()); e != nil {
			t.Fatal(e)
		}
	}
	overflow := Spec{Kind: "stun", Name: "overflow", STUN: &STUNConfig{Server: peer.Address(), TimeoutMS: 1000, Attempts: 1}}
	if _, e = g.Preview(owner, overflow); e == nil {
		t.Fatal("profile cap missing")
	}
	var ids []string
	for i := 0; i < 5; i++ {
		p, e := g.PreviewSTUNProbe(owner, fmt.Sprintf("probe%d", i))
		if e != nil {
			t.Fatal(e)
		}
		j, e := g.ExecuteSTUNProbe(owner, p.ID, NewID())
		if i == 4 {
			code(t, e, "stun_busy")
		} else {
			if e != nil {
				t.Fatal(e)
			}
			ids = append(ids, j.ID)
		}
	}
	for _, id := range ids {
		if e = g.CancelSTUNProbe(owner, id); e != nil {
			t.Fatal(e)
		}
		if j := awaitSTUN(t, g, owner, id); j.Status != "failed" || j.STUN != nil {
			t.Fatal(j)
		}
	}
}

func TestSTUNUnrelatedDDNSSaveFailureCancelsImmediately(t *testing.T) {
	peer, e := testfixture.NewSTUNPeer("udp4")
	if e != nil {
		t.Fatal(e)
	}
	defer peer.Close()
	peer.SetMode("drop")
	g := openTest(t)
	stunProfile(t, g, peer.Address(), true)
	p, _ := g.PreviewSTUNProbe(owner, "alpha")
	j, e := g.ExecuteSTUNProbe(owner, p.ID, "ddns-fence")
	if e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(time.Second)
	for peer.Requests() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	g.mu.Lock()
	other := Job{ID: NewID(), Operation: ddnsSyncOperation, Service: "synthetic-ddns", Status: "running"}
	g.state.Jobs = append(g.state.Jobs, other)
	g.writer = &failingWriter{path: g.path, at: 1}
	_, e = g.finishDDNSLocked(other, "succeeded", "", false)
	g.mu.Unlock()
	code(t, e, "outcome_unknown")
	done := awaitSTUN(t, g, owner, j.ID)
	if done.Status != "unknown" || done.Code != "persistence_uncertain" || done.STUN != nil {
		t.Fatal(done)
	}
	before := peer.Requests()
	time.Sleep(550 * time.Millisecond)
	if peer.Requests() != before {
		t.Fatal("send after unrelated failed save")
	}
}
