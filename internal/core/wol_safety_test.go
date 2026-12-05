package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"happy.local/happy/internal/testfixture"
	"happy.local/happy/internal/wolwire"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func changeWOLAtBarrier(t *testing.T, g *Gateway, p Principal, f *wolFixture, plan Plan, j Job, change string) {
	t.Helper()
	switch change {
	case "cancel":
		if _, e := g.CancelWOLSend(p, j.ID); e != nil {
			t.Fatal(e)
		}
	case "authority":
		g.RevokeAccountSession(p)
	case "identity":
		g.mu.Lock()
		b, e := g.state.Identity.ApplyProfile(p.Actor, g.state.Identity.Version(), "changed at barrier")
		if e != nil {
			g.mu.Unlock()
			t.Fatal(e)
		}
		g.state.Identity = &b
		g.mu.Unlock()
	case "version":
		g.mu.Lock()
		g.state.Version++
		g.mu.Unlock()
	case "profile":
		g.mu.Lock()
		g.state.Services[0].Enabled = false
		g.mu.Unlock()
	case "expiry":
		g.mu.Lock()
		now := plan.Expires
		g.now = func() time.Time { return now }
		g.mu.Unlock()
	case "interface":
		f.mu.Lock()
		f.inventory.Addresses[0].Up = false
		f.mu.Unlock()
	case "own-intent":
		g.mu.Lock()
		for i := range g.state.Jobs {
			if g.state.Jobs[i].ID == j.ID {
				g.state.Jobs[i].Code = "unexpected"
			}
		}
		g.mu.Unlock()
	case "frontier":
		g.mu.Lock()
		future := cloneJob(j)
		future.ID = NewID()
		future.PlanID = NewID()
		future.Status = "unknown"
		future.Code = "wol_send_unknown"
		future.WOL.Ordinal++
		future.WOL.Review.Frontier.Ordinal++
		g.state.Jobs = append(g.state.Jobs, future)
		g.state.Keys[p.Actor+":synthetic-future-frontier"] = future.ID
		g.mu.Unlock()
	case "policy":
		g.mu.Lock()
		g.privateNetworkBlocked = true
		g.mu.Unlock()
	}
}
func TestWOLFinalGuardBarriers(t *testing.T) {
	for _, phase := range []string{"before-write", "after-acceptance"} {
		for _, change := range []string{"cancel", "authority", "identity", "version", "profile", "expiry", "interface", "own-intent", "frontier", "policy", "close"} {
			t.Run(phase+"/"+change, func(t *testing.T) {
				f := newWOLFixture()
				entered, release := make(chan struct{}), make(chan struct{})
				if phase == "before-write" {
					f.entered = entered
					f.release = release
				} else {
					f.closeEntered = entered
					f.closeRelease = release
					f.closeErr = errors.New("synthetic cleanup failure")
				}
				g, p := wolGateway(t, f)
				var releaseOnce sync.Once
				releaseBarrier := func() { releaseOnce.Do(func() { close(release) }) }
				t.Cleanup(releaseBarrier)
				saveWOL(t, g, p, wolSpec())
				plan, e := g.PreviewWOLSend(p, wolSpec().Name, "")
				if e != nil {
					t.Fatal(e)
				}
				j, e := g.ExecuteWOLSend(p, plan.ID, "barrier")
				if e != nil {
					t.Fatal(e)
				}
				<-entered
				closeDone := make(chan struct{})
				if change == "close" {
					go func() { g.Close(); close(closeDone) }()
					for {
						g.mu.Lock()
						closed := g.closed
						g.mu.Unlock()
						if closed {
							break
						}
						time.Sleep(time.Millisecond)
					}
				} else {
					changeWOLAtBarrier(t, g, p, f, plan, j, change)
				}
				releaseBarrier()
				g.wolWorkers.Wait()
				if change == "close" {
					<-closeDone
				}
				g.mu.Lock()
				var result Job
				for _, v := range g.state.Jobs {
					if v.ID == j.ID {
						result = cloneJob(v)
					}
				}
				active := len(g.wolActive)
				g.mu.Unlock()
				if phase == "before-write" {
					if f.writes.Load() != 0 || result.Status != "failed" || !validWOLNotSent(result.Code) {
						t.Fatal("guard admitted write", change, f.writes.Load(), result.Status, result.Code)
					}
				} else {
					if f.writes.Load() != 1 || result.Status != "succeeded" || result.Code != "wol_socket_accepted" {
						t.Fatal("accepted transport downgraded", change, result.Status, result.Code)
					}
				}
				if f.prepares.Load() != 1 || f.closes.Load() != 1 || active != 0 || !reflect.DeepEqual(result.WOL, j.WOL) {
					t.Fatal("resource/intent invariant")
				}
			})
		}
	}
}
func TestWOLIntentAndTerminalPersistence(t *testing.T) {
	for _, at := range []int{1, 2} {
		for _, published := range []bool{false, true} {
			t.Run(fmt.Sprintf("save-%d-published-%v", at, published), func(t *testing.T) {
				f := newWOLFixture()
				g, p := wolGateway(t, f)
				saveWOL(t, g, p, wolSpec())
				plan, e := g.PreviewWOLSend(p, wolSpec().Name, "")
				if e != nil {
					t.Fatal(e)
				}
				g.writer = &failingWriter{path: g.path, at: at, after: published}
				j, e := g.ExecuteWOLSend(p, plan.ID, "fault-once")
				if at == 1 {
					code(t, e, "outcome_unknown")
				} else if e != nil {
					t.Fatal(e)
				}
				g.wolWorkers.Wait()
				if f.writes.Load() != int32(at-1) {
					t.Fatal("uncertain intent dispatched")
				}
				g.mu.Lock()
				last := cloneJob(g.state.Jobs[len(g.state.Jobs)-1])
				blocked := g.state.WriteBlocked
				g.mu.Unlock()
				if !blocked || last.Status != "unknown" || last.Code != "persistence_uncertain" || last.WOL == nil || !reflect.DeepEqual(last.WOL.Review, *plan.WOL) {
					t.Fatal("quarantine lost intent", last)
				}
				if _, e = g.ReadWOLSend(p, last.ID); e == nil || e.Error() != "unauthorized" {
					t.Fatal(e)
				}
				if _, e = g.PublicState(p); e == nil {
					t.Fatal("fenced enrolled state readable")
				}
				if _, e = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "retry-login"); e == nil {
					t.Fatal("reauth bypassed fence")
				}
				path := g.path
				g.Close()
				reopened, e := OpenWithWOLAdapter(path, OpenOptions{}, f)
				if e != nil {
					t.Fatal(e)
				}
				defer reopened.Close()
				var recovered *Job
				for _, v := range reopened.state.Jobs {
					if v.PlanID == plan.ID {
						copy := v
						recovered = &copy
					}
				}
				if at == 1 && !published {
					if recovered != nil {
						t.Fatal("unpublished intent appeared")
					}
				} else {
					if recovered == nil || recovered.WOL == nil {
						t.Fatal("lost durable intent")
					}
					wantStatus, wantCode := "unknown", "interrupted"
					if at == 2 && published {
						wantStatus, wantCode = "succeeded", "wol_socket_accepted"
					}
					if recovered.Status != wantStatus || recovered.Code != wantCode {
						t.Fatal(*recovered)
					}
				}
				if f.prepares.Load() != int32(at-1) || f.writes.Load() != int32(at-1) {
					t.Fatal("reopen redispatched", j)
				}
			})
		}
	}
}
func TestWOLPrepareAndTransportClosedResults(t *testing.T) {
	for _, test := range []struct {
		name         string
		err          error
		result       wolwire.SendResult
		status, code string
	}{
		{name: "invalid-prepare", err: errors.New("wol_invalid"), status: "failed", code: "wol_prepare_failed"},
		{name: "raw-prepare", err: errors.New("private OS detail"), status: "failed", code: "wol_prepare_failed"},
		{name: "cancelled-prepare", err: errors.New("wol_cancelled"), status: "failed", code: "wol_cancelled"},
		{name: "unknown", result: wolwire.SendResult{Disposition: wolwire.InvokedUncertain, Code: "wol_send_unknown"}, status: "unknown", code: "wol_send_unknown"},
		{name: "invalid-success", result: wolwire.SendResult{Disposition: wolwire.Accepted102, Code: "notempty"}, status: "unknown", code: "wol_send_unknown"},
		{name: "invalid-not-invoked", result: wolwire.SendResult{Disposition: wolwire.NotInvoked, Code: "raw failure"}, status: "unknown", code: "wol_send_unknown"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newWOLFixture()
			f.prepareErr = test.err
			f.result = test.result
			g, p := wolGateway(t, f)
			saveWOL(t, g, p, wolSpec())
			plan, e := g.PreviewWOLSend(p, wolSpec().Name, "")
			if e != nil {
				t.Fatal(e)
			}
			j, e := g.ExecuteWOLSend(p, plan.ID, "transport")
			if e != nil {
				t.Fatal(e)
			}
			terminal := awaitWOL(t, g, p, j.ID)
			if terminal.Status != test.status || terminal.Code != test.code {
				t.Fatal(terminal)
			}
			if test.err != nil && f.writes.Load() != 0 {
				t.Fatal("prepare failure wrote")
			}
		})
	}
}
func TestWOLSchema18EnvelopeAndProjection(t *testing.T) {
	f := newWOLFixture()
	g, p := wolGateway(t, f)
	saveWOL(t, g, p, wolSpec())
	plan, e := g.PreviewWOLSend(p, wolSpec().Name, "")
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.ExecuteWOLSend(p, plan.ID, "schema")
	if e != nil {
		t.Fatal(e)
	}
	j = awaitWOL(t, g, p, j.ID)
	state, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(state.Jobs[len(state.Jobs)-1], j) {
		t.Fatal("public projection differs")
	}
	raw, _ := json.Marshal(g.state)
	var decoded diskState
	if e = json.Unmarshal(raw, &decoded); e != nil {
		t.Fatal(e)
	}
	if got := inspectRecoveryState(raw); got.Format != "enrolled" || got.Schema != 18 || got.UnresolvedJobs != 0 {
		t.Fatal(got)
	}
	for _, place := range []string{"current", "snapshot", "operation", "audit"} {
		s := transferDiskFixture(t, 17)
		switch place {
		case "current":
			s.Services = []Spec{wolSpec()}
		case "snapshot":
			s.Snapshots = []ConfigSnapshot{{Services: []Spec{wolSpec()}}}
		case "operation":
			s.Jobs = []Job{{Operation: "wol.configure"}}
		case "audit":
			s.Audit = []Audit{{Action: "wol.send"}}
		}
		if validateStateFeatureSchema(s) == nil {
			t.Fatal("old reader floor", place)
		}
		raiseStateFeatureSchema(&s)
		if s.Schema != 18 {
			t.Fatal(place)
		}
		if e = validateStateFeatureSchema(s); e != nil {
			t.Fatal(place, e)
		}
	}
	for _, schema := range []int{1, 2, 3, 12, 16, 17, 18} {
		s := transferDiskFixture(t, schema)
		raiseStateFeatureSchema(&s)
		if s.Schema != schema {
			t.Fatal("forced migration")
		}
	}
	jobRaw, _ := json.Marshal(j)
	for name, bad := range map[string]string{
		"missing-intent":      strings.Replace(string(jobRaw), `"wol":`, `"other":`, 1),
		"duplicate":           strings.Replace(string(jobRaw), `"datagrams":1`, `"datagrams":1,"datagrams":1`, 1),
		"case":                strings.Replace(string(jobRaw), `"payloadBytes":102`, `"PayloadBytes":102`, 1),
		"null":                strings.Replace(string(jobRaw), `"datagrams":1`, `"datagrams":null`, 1),
		"float":               strings.Replace(string(jobRaw), `"ordinal":1`, `"ordinal":1.0`, 1),
		"wrong-operation":     strings.Replace(string(jobRaw), `"wol.send"`, `"stun.binding"`, 1),
		"empty-frontier-hash": strings.Replace(string(jobRaw), j.WOL.Review.Frontier.UnknownDigest, strings.Repeat("0", 64), 1),
		"noncanonical-time":   strings.Replace(string(jobRaw), j.At.Format(time.RFC3339Nano), j.At.Format("2006-01-02T15:04:05.999999999")+"+00:00", 1),
	} {
		t.Run(name, func(t *testing.T) {
			var v Job
			if json.Unmarshal([]byte(bad), &v) == nil {
				t.Fatal("malformed metadata accepted", bad)
			}
		})
	}
	clone := copySpec(wolSpec())
	original := wolSpec()
	clone.WOL.MAC = "02:99:99:99:99:99"
	if original.WOL.MAC == clone.WOL.MAC {
		t.Fatal("spec alias")
	}
	copy := cloneJob(j)
	copy.WOL.Ordinal = 999
	if copy.WOL.Ordinal == j.WOL.Ordinal {
		t.Fatal("job alias")
	}
}
func TestWOLSharedCompletionReserve(t *testing.T) {
	peer, e := testfixture.NewSTUNPeer("udp4")
	if e != nil {
		t.Fatal(e)
	}
	defer peer.Close()
	peer.SetMode("drop")
	f := newWOLFixture()
	f.entered = make(chan struct{})
	f.release = make(chan struct{})
	g, p := wolGateway(t, f)
	saveWOL(t, g, p, wolSpec())
	other := wolSpec()
	other.Name = "another-device"
	other.WOL.MAC = "02:11:22:33:44:56"
	saveWOL(t, g, p, other)
	var releaseOnce sync.Once
	releaseBarrier := func() { releaseOnce.Do(func() { close(f.release) }) }
	t.Cleanup(releaseBarrier)
	plans := []Plan{}
	for i := 0; i < 4; i++ {
		s := Spec{Kind: "stun", Name: fmt.Sprintf("stun%d", i), Enabled: true, STUN: &STUNConfig{Server: peer.Address(), TimeoutMS: 3000, Attempts: 1}}
		saveWOL(t, g, p, s)
	}
	for i := 0; i < 4; i++ {
		plan, e := g.PreviewSTUNProbe(p, fmt.Sprintf("stun%d", i))
		if e != nil {
			t.Fatal(e)
		}
		plans = append(plans, plan)
	}
	plan, e := g.PreviewWOLSend(p, wolSpec().Name, "")
	if e != nil {
		t.Fatal(e)
	}
	otherPlan, e := g.PreviewWOLSend(p, other.Name, "")
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.ExecuteWOLSend(p, plan.ID, "mixed-wol")
	if e != nil {
		t.Fatal(e)
	}
	<-f.entered
	for i := 0; i < 3; i++ {
		if _, e = g.ExecuteSTUNProbe(p, plans[i].ID, fmt.Sprintf("mixed-stun%d", i)); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = g.ExecuteSTUNProbe(p, plans[3].ID, "fifth"); e == nil || e.Error() != "stun_busy" {
		t.Fatal(e)
	}
	if _, e = g.ExecuteWOLSend(p, otherPlan.ID, "fifth-wol"); e == nil || e.Error() != "wol_busy" {
		t.Fatal(e)
	}
	releaseBarrier()
	g.wolWorkers.Wait()
	g.Close()
	if f.writes.Load() != 1 {
		t.Fatal(j)
	}
	// Serialized additions, not a guessed object size: all 0..4 WOL/STUN mixes.
	for wols := 0; wols <= 4; wols++ {
		s := transferDiskFixture(t, 18)
		s.Services = []Spec{}
		running := []Job{}
		for i := 0; i < 4; i++ {
			x := Job{ID: fmt.Sprintf("%048x", i+1), PlanID: strings.Repeat("a", 48), Actor: strings.Repeat("\x00", 256), Digest: strings.Repeat("b", 64), Status: "running", At: time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC), Service: strings.Repeat("s", 48), Version: 1}
			if i < wols {
				c := *wolSpec().WOL
				c.MAC = fmt.Sprintf("02:11:22:33:44:%02x", i)
				c.InterfaceName = strings.Repeat("<", 63)
				frontier := WOLFrontier{Ordinal: 9999, UnknownCount: 9999, UnknownDigest: strings.Repeat("a", 64), LatestUnknownJobID: strings.Repeat("b", 48)}
				c.Mode = "directed-broadcast"
				c.DestinationIPv4 = "192.168.44.255"
				x.Operation = wolSendOperation
				x.WOL = &WOLIntent{Ordinal: 10000, Review: WOLReview{Target: WOLTarget{Config: c, InterfaceIndex: 2147483647, PayloadBytes: 102, Datagrams: 1}, Frontier: frontier, UnknownAcknowledged: true}}
				x.Digest = digest(Spec{Kind: "wol", Name: x.Service, Enabled: true, WOL: &c})
			} else {
				x.Operation = stunProbeOperation
			}
			running = append(running, x)
		}
		s.Jobs = running
		before, _ := json.Marshal(s)
		for i := range s.Jobs {
			s.Jobs[i].Status = "unknown"
			s.Jobs[i].Code = "persistence_uncertain"
			if i >= wols {
				s.Jobs[i].STUN = &STUNObservation{Scope: "loopback-only", Server: "127.255.255.255:65535", Mapped: "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535", ObservedAt: s.Jobs[i].At, ElapsedMS: 3000, Attempts: 3, Fingerprint: "absent"}
			}
			s.Audit = append(s.Audit, Audit{JobID: s.Jobs[i].ID, Actor: s.Jobs[i].Actor, Action: s.Jobs[i].Operation, Digest: s.Jobs[i].Digest, Status: "succeeded", At: s.Jobs[i].At, Service: s.Jobs[i].Service})
		}
		after, _ := json.Marshal(s)
		t.Logf("shared reserve WOL=%d STUN=%d: %d bytes", wols, 4-wols, len(after)-len(before))
		if len(after)-len(before) > 16<<10 {
			t.Fatal("shared reserve overflow", wols, len(after)-len(before))
		}
	}
}

func TestWOLFinalInventoryCannotExtendTimeAuthority(t *testing.T) {
	for _, kind := range []string{"approval", "session"} {
		t.Run(kind, func(t *testing.T) {
			f := newWOLFixture()
			f.inventoryEntered = make(chan struct{})
			f.inventoryRelease = make(chan struct{})
			g, p := wolGateway(t, f)
			saveWOL(t, g, p, wolSpec())
			var clock atomic.Int64
			clock.Store(time.Now().UnixNano())
			g.mu.Lock()
			g.now = func() time.Time { return time.Unix(0, clock.Load()).UTC() }
			if kind == "session" {
				p.authority.expires = g.now().Add(time.Second)
			}
			g.mu.Unlock()
			plan, e := g.PreviewWOLSend(p, wolSpec().Name, "")
			if e != nil {
				t.Fatal(e)
			}
			j, e := g.ExecuteWOLSend(p, plan.ID, "inventory-time")
			if e != nil {
				t.Fatal(e)
			}
			<-f.inventoryEntered
			if kind == "approval" {
				clock.Store(plan.Expires.UnixNano())
			} else {
				clock.Add(int64(2 * time.Second))
			}
			close(f.inventoryRelease)
			g.wolWorkers.Wait()
			g.mu.Lock()
			last := g.state.Jobs[len(g.state.Jobs)-1]
			g.mu.Unlock()
			want := "wol_approval_expired"
			if kind == "session" {
				want = "wol_authority_changed"
			}
			if f.writes.Load() != 0 || last.Code != want || last.Status != "failed" {
				t.Fatal("inventory extended time authority", j.ID, last.Status, last.Code, f.writes.Load())
			}
		})
	}
}

func TestWOLCapacityMeasuresLongestNotSentOutcome(t *testing.T) {
	f := newWOLFixture()
	g, p := wolGateway(t, f)
	saveWOL(t, g, p, wolSpec())
	plan, e := g.PreviewWOLSend(p, wolSpec().Name, "")
	if e != nil {
		t.Fatal(e)
	}
	j := g.wolIntent(plan, p, NewID(), "bound")
	running := clone(g.state)
	running.Jobs = append(running.Jobs, j)
	running.Keys[p.Actor+":bound"] = j.ID
	terminal := clone(running)
	terminal.Jobs[len(terminal.Jobs)-1].Status = "failed"
	terminal.Jobs[len(terminal.Jobs)-1].Code = "wol_platform_unsupported"
	terminal.Audit = append(terminal.Audit, Audit{JobID: j.ID, Actor: j.Actor, Action: wolSendOperation, Digest: j.Digest, Status: "failed", At: time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC), Service: j.Service})
	terminal.Runtime = map[string]string{"padding": ""}
	raw, _ := json.Marshal(terminal)
	running.Runtime = map[string]string{"padding": strings.Repeat("x", stateMaxBytes-stateRecoveryReserve-len(raw)+1)}
	if e = wolCompletionCapacity(running, j); e == nil {
		t.Fatal("longest terminal phase exceeds admission ceiling")
	}
}
