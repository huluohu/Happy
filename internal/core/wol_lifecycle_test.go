package core

import (
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/wolwire"
	"strings"
	"sync"
	"testing"
	"time"
)

func wolUnknown(t *testing.T) (*Gateway, Principal, *wolFixture, Job) {
	t.Helper()
	f := newWOLFixture()
	f.result = wolwire.SendResult{Disposition: wolwire.InvokedUncertain, Code: "wol_send_unknown"}
	g, p := wolGateway(t, f)
	saveWOL(t, g, p, wolSpec())
	plan, e := g.PreviewWOLSend(p, wolSpec().Name, "")
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.ExecuteWOLSend(p, plan.ID, "first-unknown")
	if e != nil {
		t.Fatal(e)
	}
	g.wolWorkers.Wait()
	return g, p, f, j
}
func TestWOLUnknownStageLifecycle(t *testing.T) {
	for _, change := range []string{"failed-preview", "expiry", "identity", "config", "frontier", "logout", "reopen"} {
		t.Run(change, func(t *testing.T) {
			g, p, f, j := wolUnknown(t)
			r, e := g.ReadWOLSend(p, j.ID)
			if e != nil || r.UnknownReview == nil {
				t.Fatal(e)
			}
			ack, e := g.AcknowledgeWOLUnknown(p, r.UnknownReview.ID)
			if e != nil {
				t.Fatal(e)
			}
			switch change {
			case "failed-preview":
				f.mu.Lock()
				f.inventory.Addresses[0].Up = false
				f.mu.Unlock()
				if _, e = g.PreviewWOLSend(p, wolSpec().Name, ack.ID); e == nil {
					t.Fatal("stale interface admitted")
				}
				f.mu.Lock()
				f.inventory.Addresses[0].Up = true
				f.mu.Unlock()
				plan, e := g.PreviewWOLSend(p, wolSpec().Name, ack.ID)
				if e != nil || plan.Expires != ack.Expires {
					t.Fatal("failed preview consumed or extended ack", e)
				}
				return
			case "expiry":
				g.mu.Lock()
				now := ack.Expires
				g.now = func() time.Time { return now }
				g.mu.Unlock()
			case "identity":
				g.mu.Lock()
				b, err := g.state.Identity.ApplyProfile(p.Actor, g.state.Identity.Version(), "new profile")
				if err != nil {
					t.Fatal(err)
				}
				g.state.Identity = &b
				g.mu.Unlock()
			case "config":
				g.mu.Lock()
				g.state.Version++
				g.mu.Unlock()
			case "frontier":
				g.mu.Lock()
				old := g.state.Jobs[len(g.state.Jobs)-1]
				old.ID = NewID()
				old.PlanID = NewID()
				old.WOL = &WOLIntent{Review: old.WOL.Review, Ordinal: 2}
				old.WOL.Review.Frontier, _ = wolFrontier(g.state.Jobs, old.WOL.Review.Target.Config.MAC)
				old.WOL.Review.UnknownAcknowledged = true
				g.state.Jobs = append(g.state.Jobs, old)
				g.mu.Unlock()
			case "logout":
				g.RevokeAccountSession(p)
			case "reopen":
				path := g.path
				g.Close()
				g, e = OpenWithWOLAdapter(path, OpenOptions{}, f)
				if e != nil {
					t.Fatal(e)
				}
				defer g.Close()
				p, e = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "restored")
				if e != nil {
					t.Fatal(e)
				}
			}
			_, e = g.PreviewWOLSend(p, wolSpec().Name, ack.ID)
			want := "wol_ack_stale"
			switch change {
			case "expiry":
				want = "wol_ack_expired"
			case "logout":
				want = "unauthorized"
			case "reopen":
				want = "approval_binding"
			}
			code(t, e, want)
		})
	}
}
func TestWOLReviewStageCapsAndAuthorityCleanup(t *testing.T) {
	g, p, _, j := wolUnknown(t)
	for n := 0; n < 4; n++ {
		if _, e := g.ReadWOLSend(p, j.ID); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := g.ReadWOLSend(p, j.ID); e == nil || e.Error() != "wol_stage_capacity" {
		t.Fatal(e)
	}
	for n := 0; n < 15; n++ {
		other, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", fmt.Sprintf("cap-%d", n))
		if e != nil {
			t.Fatal(e)
		}
		for i := 0; i < 4; i++ {
			if _, e = g.ReadWOLSend(other, j.ID); e != nil {
				t.Fatal(e)
			}
		}
	}
	other, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "cap-overflow")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ReadWOLSend(other, j.ID); e == nil || e.Error() != "wol_stage_capacity" {
		t.Fatal(e)
	}
	g.RevokeAccountSession(p)
	if _, e = g.ReadWOLSend(other, j.ID); e != nil {
		t.Fatal("retired principal kept its capacity", e)
	}
}
func TestWOLConcurrentAdmissionAndNotSentOrdinal(t *testing.T) {
	f := newWOLFixture()
	f.result = wolwire.SendResult{Disposition: wolwire.NotInvoked, Code: "wol_deadline"}
	g, p := wolGateway(t, f)
	saveWOL(t, g, p, wolSpec())
	a, e := g.PreviewWOLSend(p, wolSpec().Name, "")
	if e != nil {
		t.Fatal(e)
	}
	b, e := g.PreviewWOLSend(p, wolSpec().Name, "")
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i, plan := range []Plan{a, b} {
		wg.Add(1)
		go func(i int, plan Plan) {
			defer wg.Done()
			_, e := g.ExecuteWOLSend(p, plan.ID, fmt.Sprintf("parallel%d", i))
			results <- e
		}(i, plan)
	}
	wg.Wait()
	close(results)
	success := 0
	for e := range results {
		if e == nil {
			success++
		} else if e.Error() != "wol_frontier_conflict" {
			t.Fatal(e)
		}
	}
	g.wolWorkers.Wait()
	if success != 1 || f.writes.Load() != 1 {
		t.Fatal("CAS did not admit exactly one", success)
	}
	next, e := g.PreviewWOLSend(p, wolSpec().Name, "")
	if e != nil || next.WOL.Frontier.Ordinal != 1 || next.WOL.Frontier.UnknownCount != 0 {
		t.Fatal(next, e)
	}
	j, e := g.ExecuteWOLSend(p, next.ID, "new-approval")
	if e != nil || j.WOL.Ordinal != 2 {
		t.Fatal(j, e)
	}
	g.wolWorkers.Wait()
}
func TestWOLHistoryAliasCannotReplaceReceiptACL(t *testing.T) {
	g, p, f, j := wolUnknown(t)
	s := wolSpec()
	s.Enabled = false
	saveWOL(t, g, p, s)
	saveWOL(t, g, p, Spec{Kind: "stun", Name: s.Name, STUN: &STUNConfig{Server: "127.0.0.1:3478", TimeoutMS: 500, Attempts: 1}})
	alias := wolSpec()
	alias.Name = "new-name"
	saveWOL(t, g, p, alias)
	if _, e := g.PreviewWOLSend(p, alias.Name, ""); e == nil || e.Error() != "wol_ack_required" {
		t.Fatal("kind replacement cleared history", e)
	}
	verifier, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic scoped reader fixture")
	if e != nil {
		t.Fatal(e)
	}
	if e = g.applyIdentity(p.Actor, g.state.Identity.Version(), identity.Change{Operation: "create", Account: identity.Account{Username: "alias-reader", DisplayName: "Reader", Role: "viewer", Scoped: true, ServiceNames: []string{alias.Name}}, Verifier: verifier}); e != nil {
		t.Fatal(e)
	}
	reader, e := g.AuthenticateIdentity("alias-reader", "synthetic scoped reader fixture", "reader")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ReadWOLSend(reader, j.ID); e == nil || e.Error() != "forbidden" {
		t.Fatal("MAC equality replaced original ACL", e)
	}
	state, e := g.PublicState(reader)
	if e != nil {
		t.Fatal(e)
	}
	for _, job := range state.Jobs {
		if job.ID == j.ID {
			t.Fatal("state bypassed receipt ACL")
		}
	}
	if _, e = g.WOLInterfaces(reader); e == nil {
		t.Fatal("viewer enumerated interfaces")
	}
	if f.writes.Load() != 1 {
		t.Fatal("history/alias sent")
	}
}
func TestWOLCapacityRejectionPreservesApproval(t *testing.T) {
	f := newWOLFixture()
	g, p := wolGateway(t, f)
	saveWOL(t, g, p, wolSpec())
	plan, e := g.PreviewWOLSend(p, wolSpec().Name, "")
	if e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	original := g.state.Runtime
	g.state.Runtime = map[string]string{"padding": strings.Repeat("x", stateMaxBytes)}
	beforeJobs, beforeKeys := len(g.state.Jobs), len(g.state.Keys)
	g.mu.Unlock()
	if _, e = g.ExecuteWOLSend(p, plan.ID, "capacity-key"); e == nil || e.Error() != "storage_limit" {
		t.Fatal(e)
	}
	if len(g.state.Jobs) != beforeJobs || len(g.state.Keys) != beforeKeys || f.prepares.Load() != 0 {
		t.Fatal("capacity rejection consumed intent")
	}
	g.mu.Lock()
	g.state.Runtime = original
	g.mu.Unlock()
	if _, e = g.ExecuteWOLSend(p, plan.ID, "capacity-key"); e != nil {
		t.Fatal("approval not retained", e)
	}
	g.wolWorkers.Wait()
}
func TestWOLSchemaRejectsTamperedHistoricalFrontier(t *testing.T) {
	g, p, _, j := wolUnknown(t)
	r, e := g.ReadWOLSend(p, j.ID)
	if e != nil {
		t.Fatal(e)
	}
	ack, e := g.AcknowledgeWOLUnknown(p, r.UnknownReview.ID)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.PreviewWOLSend(p, wolSpec().Name, ack.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteWOLSend(p, plan.ID, "second-unknown"); e != nil {
		t.Fatal(e)
	}
	g.wolWorkers.Wait()
	s := clone(g.state)
	s.Jobs[len(s.Jobs)-1].WOL.Review.Frontier.UnknownDigest = strings.Repeat("a", 64)
	raw, _ := json.Marshal(s)
	var decoded diskState
	if json.Unmarshal(raw, &decoded) == nil {
		t.Fatal("forged historical acknowledgment frontier accepted")
	}
}

func TestWOLInitialConfigurationIntentRetainsOperationIdentity(t *testing.T) {
	f := newWOLFixture()
	g, p := wolGateway(t, f)
	verifier, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic second owner fixture")
	if e != nil {
		t.Fatal(e)
	}
	if e = g.applyIdentity(p.Actor, g.state.Identity.Version(), identity.Change{Operation: "create", Account: identity.Account{Username: "backup-owner", DisplayName: "Backup owner", Role: "owner"}, Verifier: verifier}); e != nil {
		t.Fatal(e)
	}

	plan, e := g.Preview(p, wolSpec())
	if e != nil {
		t.Fatal(e)
	}
	if plan.Operation != "wol.configure" || plan.WOL != nil {
		t.Fatal("initial configuration lost typed operation", plan.Operation)
	}
	g.writer = &failingWriter{path: g.path, at: 1, after: true}
	_, e = g.Execute(p, plan.ID, "initial-config-unknown")
	code(t, e, "outcome_unknown")
	path := g.path
	g.Close()
	reopened, e := OpenWithWOLAdapter(path, OpenOptions{}, f)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	if reopened.state.Schema != 18 || len(reopened.state.Services) != 0 || len(reopened.state.Jobs) != 1 || reopened.state.Jobs[0].Operation != "wol.configure" {
		t.Fatal("historical operation lost on reopen", reopened.state.Schema, reopened.state.Jobs)
	}

	fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "reopened-owner")
	if e != nil {
		t.Fatal(e)
	}
	receipt, e := reopened.Execute(fresh, plan.ID, "initial-config-unknown")
	if e != nil || receipt.Operation != "wol.configure" || receipt.Status != "unknown" {
		t.Fatal("owner original receipt unavailable", receipt, e)
	}
	public, e := reopened.PublicState(fresh)
	if e != nil || public.Jobs[0].Operation != "wol.configure" {
		t.Fatal("public historical operation lost", e)
	}
	var backup string
	for _, a := range reopened.state.Identity.Accounts() {
		if a.Username == "backup-owner" {
			backup = a.ID
		}
	}
	account, _ := reopened.state.Identity.Resolve(fresh.Actor, fresh.AuthVersion)
	account.ID = ""
	account.Revision = 0
	account.AuthVersion = 0
	account.Scoped = true
	account.ServiceNames = []string{wolSpec().Name}
	if e = reopened.applyIdentity(backup, reopened.state.Identity.Version(), identity.Change{Operation: "update", TargetID: fresh.Actor, Account: account}); e != nil {
		t.Fatal(e)
	}
	scoped, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "reopened-scoped-owner")
	if e != nil {
		t.Fatal(e)
	}
	_, e = reopened.Execute(scoped, plan.ID, "initial-config-unknown")
	code(t, e, "wol_owner_required")
	if _, e = reopened.Preview(scoped, wolSpec()); e == nil || e.Error() != "wol_owner_required" {
		t.Fatal("scoped owner configured new WOL", e)
	}
	if f.interfaces.Load() != 0 || f.prepares.Load() != 0 {
		t.Fatal("configuration intent called adapter")
	}
}

type wolBarrierWriter struct {
	path             string
	entered, release chan struct{}
	fail             bool
}

func (w *wolBarrierWriter) Save(s diskState) error {
	if w.entered != nil {
		close(w.entered)
		<-w.release
		w.entered = nil
		if w.fail {
			return fail("synthetic_save_failure")
		}
	}
	return save(w.path, s)
}
func TestWOLCancelThenStateProvesOnlyUnadmittedIntent(t *testing.T) {
	for _, first := range []string{"cancel", "admit", "uncertain-save"} {
		t.Run(first, func(t *testing.T) {
			f := newWOLFixture()
			g, p := wolGateway(t, f)
			saveWOL(t, g, p, wolSpec())
			plan, e := g.PreviewWOLSend(p, wolSpec().Name, "")
			if e != nil {
				t.Fatal(e)
			}
			if first == "cancel" {
				if e = g.Cancel(p, plan.ID); e != nil {
					t.Fatal(e)
				}
				_, e = g.ExecuteWOLSend(p, plan.ID, "racing-execute")
				code(t, e, "cancelled")
				state, e := g.PublicState(p)
				if e != nil {
					t.Fatal(e)
				}
				for _, j := range state.Jobs {
					if j.PlanID == plan.ID {
						t.Fatal("cancel-before-admission created intent")
					}
				}
				if f.prepares.Load() != 0 {
					t.Fatal("cancelled intent dispatched")
				}
				return
			}
			entered, release := make(chan struct{}), make(chan struct{})
			g.writer = &wolBarrierWriter{path: g.path, entered: entered, release: release, fail: first == "uncertain-save"}
			executed := make(chan error, 1)
			go func() { _, e := g.ExecuteWOLSend(p, plan.ID, "racing-execute"); executed <- e }()
			<-entered
			cancelled := make(chan error, 1)
			go func() { cancelled <- g.Cancel(p, plan.ID) }()
			close(release)
			executeErr, cancelErr := <-executed, <-cancelled
			if first == "uncertain-save" {
				code(t, executeErr, "outcome_unknown")
				code(t, cancelErr, "unauthorized")
				if _, e = g.PublicState(p); e == nil {
					t.Fatal("fenced read used as proof")
				}
				if f.writes.Load() != 0 {
					t.Fatal("uncertain intent sent")
				}
				return
			}
			if executeErr != nil || cancelErr != nil {
				t.Fatal(executeErr, cancelErr)
			}
			state, e := g.PublicState(p)
			if e != nil {
				t.Fatal(e)
			}
			found := 0
			for _, j := range state.Jobs {
				if j.Operation == wolSendOperation && j.PlanID == plan.ID {
					found++
				}
			}
			if found != 1 {
				t.Fatal("cancel acknowledgement hid prior admission", found)
			}
			g.wolWorkers.Wait()
		})
	}
}

func TestWOLProfileLimitAndWholeConfiguration(t *testing.T) {
	services := []Spec{}
	for i := 0; i < 32; i++ {
		s := wolSpec()
		s.Name = fmt.Sprintf("device%d", i)
		s.WOL.MAC = fmt.Sprintf("02:11:22:33:44:%02x", i)
		services = append(services, s)
	}
	if e := validateServices(services); e != nil {
		t.Fatal(e)
	}
	extra := wolSpec()
	extra.Name = "overflow"
	extra.WOL.MAC = "02:11:22:33:45:01"
	code(t, validateServices(append(services, extra)), "wol_limit")
	extra.WOL.MAC = services[0].WOL.MAC
	code(t, validateServices(append(services[:31], extra)), "wol_duplicate_mac")
	wrong := wolSpec()
	wrong.Kind = "stun"
	if validate(wrong) == nil {
		t.Fatal("WOL pointer on non-WOL accepted")
	}
}

func TestWOLLaterSuccessDoesNotResolveHistoricalUnknown(t *testing.T) {
	g, p, f, j := wolUnknown(t)
	r, e := g.ReadWOLSend(p, j.ID)
	if e != nil {
		t.Fatal(e)
	}
	ack, e := g.AcknowledgeWOLUnknown(p, r.UnknownReview.ID)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.PreviewWOLSend(p, wolSpec().Name, ack.ID)
	if e != nil {
		t.Fatal(e)
	}
	f.result = wolwire.SendResult{Disposition: wolwire.Accepted102}
	next, e := g.ExecuteWOLSend(p, plan.ID, "later-success")
	if e != nil {
		t.Fatal(e)
	}
	terminal := awaitWOL(t, g, p, next.ID)
	if terminal.Status != "succeeded" || terminal.WOL.Ordinal != 2 {
		t.Fatal(terminal)
	}
	frontier, e := wolFrontier(g.state.Jobs, wolSpec().WOL.MAC)
	if e != nil || frontier.UnknownCount != 1 || frontier.LatestUnknownJobID != j.ID {
		t.Fatal(frontier, e)
	}
	raw, _ := json.Marshal(g.state)
	inspection := inspectRecoveryState(raw)
	if inspection.Format != "enrolled" || inspection.UnresolvedJobs != 1 {
		t.Fatal("native inspection lost unresolved unknown", inspection)
	}
}

func TestWOLExtraneousAcknowledgmentWithoutUnknownIsStale(t *testing.T) {
	f := newWOLFixture()
	g, p := wolGateway(t, f)
	saveWOL(t, g, p, wolSpec())
	_, e := g.PreviewWOLSend(p, wolSpec().Name, NewID())
	code(t, e, "wol_ack_stale")
	if f.interfaces.Load() != 0 {
		t.Fatal("extraneous ack enumerated inventory")
	}
}
