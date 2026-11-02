package core

import (
	"encoding/json"
	"happy.local/happy/internal/identity"
	"strings"
	"sync"
	"testing"
	"time"
)

func profileGateway(t *testing.T) (*Gateway, Principal) {
	t.Helper()
	g := openTest(t)
	if e := g.installIdentity(fixtureIdentity(t)); e != nil {
		t.Fatal(e)
	}
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "synthetic-profile-session")
	if e != nil {
		t.Fatal(e)
	}
	return g, p
}
func TestAccountProfileRequiresReauthAndAtomicBoundApproval(t *testing.T) {
	g, p := profileGateway(t)
	draft := AccountDraft{Operation: "profile", DisplayName: "Profile revised"}
	if _, e := g.PreviewAccountChange(p, draft, "wrong synthetic password"); e == nil || e.Error() != "reauth_failed" {
		t.Fatal("missing reauthentication", e)
	}
	plan, e := g.PreviewAccountChange(p, draft, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if plan.Operation != "identity.profile" || plan.IdentityVersion != 1 || plan.Version != 0 || plan.Before.DisplayName != "Fixture owner" || plan.After.DisplayName != "Profile revised" {
		t.Fatal("wrong safe review")
	}
	raw, _ := json.Marshal(plan)
	for _, secret := range []string{p.Session, "synthetic persistent identity fixture", "$argon2id$", g.accountPlans[plan.ID].reference} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("public plan leaked private material")
		}
	}
	other, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "other synthetic session")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(other, plan.ID, "profile-key"); e == nil || e.Error() != "approval_binding" {
		t.Fatal("foreign session consumed approval", e)
	}
	job, e := g.ExecuteAccountChange(p, plan.ID, "profile-key")
	if e != nil || job.Status != "succeeded" {
		t.Fatal("approved change failed", e)
	}
	if g.state.Identity.Version() != 2 || g.state.Version != 0 || len(g.state.Snapshots) != 0 || len(g.state.Jobs) != 1 || len(g.state.Audit) != 1 {
		t.Fatal("identity/receipt/audit/config transaction wrong")
	}
	current, e := g.CurrentIdentity(p)
	if e != nil || current.DisplayName != "Profile revised" {
		t.Fatal("profile changed authority or did not persist", e)
	}
	retry, e := g.ExecuteAccountChange(p, plan.ID, "profile-key")
	if e != nil || retry.ID != job.ID {
		t.Fatal("idempotent receipt replay failed", e)
	}
	if _, e = g.ExecuteAccountChange(p, plan.ID, "other-profile-key"); e == nil || e.Error() != "approval_consumed" {
		t.Fatal("approval reused", e)
	}
	state, e := g.PublicState(p)
	if e != nil || state.IdentityVersion != 2 {
		t.Fatal("state identity version missing", e)
	}
	raw, _ = json.Marshal(state)
	if strings.Contains(string(raw), "Profile revised") || strings.Contains(string(raw), "$argon2id$") {
		t.Fatal("private identity entered service state")
	}
}
func TestAccountProfileCancelExpiryAndConcurrentVersions(t *testing.T) {
	g, p := profileGateway(t)
	now := time.Now()
	g.now = func() time.Time { return now }
	draft := AccountDraft{Operation: "profile", DisplayName: "Cancelled"}
	plan, e := g.PreviewAccountChange(p, draft, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if e = g.CancelAccountChange(p, plan.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(p, plan.ID, "cancelled-profile"); e == nil || e.Error() != "cancelled" {
		t.Fatal("cancelled approval applied", e)
	}
	draft.DisplayName = "Expired"
	plan, e = g.PreviewAccountChange(p, draft, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	now = now.Add(3 * time.Minute)
	if _, e = g.ExecuteAccountChange(p, plan.ID, "expired-profile"); e == nil || e.Error() != "approval_expired" {
		t.Fatal("expired approval applied", e)
	}
	draft.DisplayName = "One"
	first, e := g.PreviewAccountChange(p, draft, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	draft.DisplayName = "Two"
	second, e := g.PreviewAccountChange(p, draft, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for index, id := range []string{first.ID, second.ID} {
		wg.Add(1)
		go func(index int, id string) {
			defer wg.Done()
			_, e := g.ExecuteAccountChange(p, id, []string{"one-profile", "two-profile"}[index])
			results <- e
		}(index, id)
	}
	wg.Wait()
	close(results)
	wins := 0
	for e := range results {
		if e == nil {
			wins++
		} else if e.Error() != "identity_conflict" {
			t.Fatal("wrong CAS failure", e)
		}
	}
	if wins != 1 || g.state.Identity.Version() != 2 || len(g.state.Jobs) != 1 {
		t.Fatal("concurrent profile CAS failed", wins)
	}
}
func TestAccountProfileAmbiguousPersistenceNeverReplaysMutation(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(map[bool]string{false: "before-save", true: "after-rename"}[after], func(t *testing.T) {
			g, p := profileGateway(t)
			plan, e := g.PreviewAccountChange(p, AccountDraft{Operation: "profile", DisplayName: "Durable profile"}, "synthetic persistent identity fixture")
			if e != nil {
				t.Fatal(e)
			}
			g.writer = &failingWriter{path: g.path, at: 1, after: after}
			if _, e = g.ExecuteAccountChange(p, plan.ID, "ambiguous-profile"); e == nil || e.Error() != "outcome_unknown" {
				t.Fatal("ambiguous save not fenced", e)
			}
			if !g.state.WriteBlocked || g.CheckPrincipal(p) == nil {
				t.Fatal("uncertain initialized store remained usable")
			}
			path := g.path
			g.Close()
			reopened, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			defer reopened.Close()
			fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "synthetic reopened profile session")
			if e != nil {
				t.Fatal(e)
			}
			receipt, e := reopened.ExecuteAccountChange(fresh, plan.ID, "ambiguous-profile")
			if after {
				if e != nil || receipt.Status != "succeeded" || reopened.state.Identity.Version() != 2 || len(reopened.state.Jobs) != 1 {
					t.Fatal("committed mutation/receipt lost or replayed", e)
				}
			} else if e == nil || e.Error() != "plan_missing" || reopened.state.Identity.Version() != 1 || len(reopened.state.Jobs) != 0 {
				t.Fatal("uncommitted secret operation replayed", e)
			}
		})
	}
}
func TestViewerProfileReceiptIsOwnOnly(t *testing.T) {
	g, p := profileGateway(t)
	first := g.state.Identity.Accounts()[0]
	verifier, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic viewer profile password")
	if e != nil {
		t.Fatal(e)
	}
	if e = g.applyIdentity(first.ID, 1, identity.Change{Operation: "create", Account: identity.Account{Username: "profile-viewer", DisplayName: "Viewer", Role: "viewer", Scoped: true, ServiceNames: []string{"synthetic-service"}}, Verifier: verifier}); e != nil {
		t.Fatal(e)
	}
	viewer, e := g.AuthenticateIdentity("profile-viewer", "synthetic viewer profile password", "synthetic viewer profile session")
	if e != nil {
		t.Fatal(e)
	}
	for _, actor := range []struct {
		p              Principal
		name, password string
	}{{viewer, "Viewer updated", "synthetic viewer profile password"}, {p, "Owner updated", "synthetic persistent identity fixture"}} {
		plan, e := g.PreviewAccountChange(actor.p, AccountDraft{Operation: "profile", DisplayName: actor.name}, actor.password)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = g.ExecuteAccountChange(actor.p, plan.ID, "same own profile key"); e != nil {
			t.Fatal(e)
		}
	}
	state, e := g.PublicState(viewer)
	if e != nil || len(state.Jobs) != 1 || state.Jobs[0].Operation != "identity.profile" {
		t.Fatal("viewer profile receipts missing or foreign receipt leaked", e, len(state.Jobs))
	}
	// Duplicate legacy job identifiers cannot turn the own-receipt allowlist
	// into authorization for a foreign operation.
	foreign := g.state.Jobs[0]
	foreign.Actor = "foreign synthetic actor"
	foreign.Operation = "tcp.configure"
	g.state.Jobs = append(g.state.Jobs, foreign)
	state, e = g.PublicState(viewer)
	if e != nil || len(state.Jobs) != 1 {
		t.Fatal("job identifier collision granted foreign receipt", e, len(state.Jobs))
	}
	page, e := g.QueryAudit(viewer, AuditQuery{Action: "identity.profile"})
	if e != nil || len(page.Entries) != 1 {
		t.Fatal("own profile audit boundary wrong", e, len(page.Entries))
	}
}

func TestAccountProfileConfigBindingAndOwnReadProjection(t *testing.T) {
	g, p := profileGateway(t)
	current, e := g.ReadProfile(p)
	if e != nil || current.Username != "fixture-owner" || current.DisplayName != "Fixture owner" || current.IdentityVersion != 1 || len(current.Jobs) != 0 {
		t.Fatal("wrong actual profile read", e)
	}
	plan, e := g.PreviewAccountChange(p, AccountDraft{Operation: "profile", DisplayName: "Pending"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	service, e := g.Preview(p, Spec{Name: "synthetic-disabled", Listen: "127.0.0.1:18080", Target: "127.0.0.1:19090", Enabled: false})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, service.ID, "synthetic network key"); e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(p, plan.ID, "stale network profile"); e == nil || e.Error() != "config_conflict" {
		t.Fatal("profile approval ignored config version", e)
	}
	for i := 0; i < 25; i++ {
		g.state.Jobs = append(g.state.Jobs, Job{ID: NewID(), Actor: p.Actor, Operation: profileOperation, Status: "succeeded", At: g.now()})
	}
	g.state.Jobs = append(g.state.Jobs, Job{ID: NewID(), Actor: "foreign synthetic actor", Operation: profileOperation, Status: "succeeded", At: g.now()})
	current, e = g.ReadProfile(p)
	if e != nil || len(current.Jobs) != 20 || !current.More {
		t.Fatal("profile history unbounded or wrong", e)
	}
	raw, _ := json.Marshal(current)
	for _, secret := range []string{p.Session, "$argon2id$", "foreign synthetic actor", "synthetic persistent identity fixture"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("profile projection leaked private/foreign data")
		}
	}
}

func TestAccountSessionRevocationDestroysPendingReauthProof(t *testing.T) {
	g, p := profileGateway(t)
	plan, e := g.PreviewAccountChange(p, AccountDraft{Operation: "profile", DisplayName: "Unsubmitted"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	approval := g.accountPlans[plan.ID]
	g.RevokeAccountSession(p)
	if value, e := g.accountIntents.Take(approval.reference, approval.binding); e == nil || len(value) > 0 {
		clear(value)
		t.Fatal("revocation retained usable proof")
	}
	if _, e := g.ExecuteAccountChange(p, plan.ID, "revoked profile key"); e == nil || e.Error() != "unauthorized" {
		t.Fatal("revoked proof still approved", e)
	}
	if len(g.state.Jobs) != 0 || g.state.Identity.Version() != 1 {
		t.Fatal("revocation modified durable identity")
	}
}
