package core

import (
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/identity"
	"strings"
	"sync"
	"testing"
)

func accessGateway(t *testing.T) (*Gateway, Principal, identity.Account) {
	t.Helper()
	g := openTest(t)
	b := fixtureIdentity(t)
	v, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	b, e = b.Apply(b.Accounts()[0].ID, b.Version(), identity.Change{Operation: "create", Account: identity.Account{Username: "second-owner", DisplayName: "Second synthetic owner", Role: "owner"}, Verifier: v})
	if e != nil {
		t.Fatal(e)
	}
	if e = g.installIdentity(b); e != nil {
		t.Fatal(e)
	}
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "access-owner-session")
	if e != nil {
		t.Fatal(e)
	}
	return g, p, b.Accounts()[1]
}
func TestAccountAccessListAndApprovedAuthorityChange(t *testing.T) {
	g, p, target := accessGateway(t)
	list, e := g.ReadAccounts(p)
	if e != nil || len(list.Accounts) != 2 {
		t.Fatal("missing private owner list", e)
	}
	other, e := g.AuthenticateIdentity(target.Username, "synthetic persistent identity fixture", "target-session")
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.PreviewAccountChange(p, AccountDraft{Operation: "access", TargetID: target.ID, Role: "viewer"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if plan.Operation != "identity.access" || plan.After.Role != "viewer" || plan.After.AuthVersion != target.AuthVersion+1 {
		t.Fatal("wrong access review")
	}
	if _, e = g.ExecuteAccountChange(p, plan.ID, "access-key"); e != nil {
		t.Fatal(e)
	}
	if e = g.CheckPrincipal(other); e == nil {
		t.Fatal("old role session remained authorized")
	}
	fresh, e := g.AuthenticateIdentity(target.Username, "synthetic persistent identity fixture", "fresh-viewer-session")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ReadAccounts(fresh); e == nil {
		t.Fatal("viewer enumerated accounts")
	}
	if _, e = g.PreviewAccountChange(fresh, AccountDraft{Operation: "access", TargetID: p.Actor, Role: "viewer"}, "synthetic persistent identity fixture"); e == nil {
		t.Fatal("viewer changed owner")
	}
	state, e := g.PublicState(fresh)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(state)
	if strings.Contains(string(raw), "identity.access") {
		t.Fatal("viewer saw admin receipt")
	}
}
func TestAccountAccessLastOwnerAndDisableRecovery(t *testing.T) {
	g, p, target := accessGateway(t)
	a, e := g.PreviewAccountChange(p, AccountDraft{Operation: "access", TargetID: target.ID, Role: "owner", Disabled: true}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	b, e := g.PreviewAccountChange(p, AccountDraft{Operation: "access", TargetID: p.Actor, Role: "viewer"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(p, a.ID, "disable-key"); e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(p, b.ID, "stale-last-owner"); e == nil {
		t.Fatal("concurrent last-owner removal")
	}
	if _, e = g.PreviewAccountChange(p, AccountDraft{Operation: "access", TargetID: p.Actor, Role: "viewer"}, "synthetic persistent identity fixture"); e == nil || e.Error() != "last_owner" {
		t.Fatal("last owner not protected", e)
	}
	if _, e = g.AuthenticateIdentity(target.Username, "synthetic persistent identity fixture", "disabled-session"); e == nil {
		t.Fatal("disabled account logged in")
	}
	restore, e := g.PreviewAccountChange(p, AccountDraft{Operation: "access", TargetID: target.ID, Role: "owner"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(p, restore.ID, "enable-key"); e != nil {
		t.Fatal(e)
	}
	if _, e = g.AuthenticateIdentity(target.Username, "synthetic persistent identity fixture", "enabled-session"); e != nil {
		t.Fatal("re-enabled login failed", e)
	}
}

func TestConcurrentAccountAccessCannotDisableEveryOwner(t *testing.T) {
	g, p, target := accessGateway(t)
	second, e := g.AuthenticateIdentity(target.Username, "synthetic persistent identity fixture", "second-admin-session")
	if e != nil {
		t.Fatal(e)
	}
	first, e := g.PreviewAccountChange(p, AccountDraft{Operation: "access", TargetID: target.ID, Role: "owner", Disabled: true}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	other, e := g.PreviewAccountChange(second, AccountDraft{Operation: "access", TargetID: p.Actor, Role: "owner", Disabled: true}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i, v := range []struct {
		p  Principal
		id string
	}{{p, first.ID}, {second, other.ID}} {
		wg.Add(1)
		go func(p Principal, id string, i int) {
			defer wg.Done()
			_, err := g.ExecuteAccountChange(p, id, fmt.Sprintf("concurrent-access-%d", i))
			results <- err
		}(v.p, v.id, i)
	}
	wg.Wait()
	close(results)
	wins := 0
	for err := range results {
		if err == nil {
			wins++
		}
	}
	if wins != 1 {
		t.Fatal("expected exactly one authorized owner change", wins)
	}
	owners := 0
	for _, a := range g.state.Identity.Accounts() {
		if a.Role == "owner" && !a.Disabled && !a.Scoped {
			owners++
		}
	}
	if owners != 1 {
		t.Fatal("lost last active owner", owners)
	}
}
func TestAccountAccessUnknownSaveReconcilesWithoutReplay(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(fmt.Sprint(after), func(t *testing.T) {
			g, p, target := accessGateway(t)
			plan, e := g.PreviewAccountChange(p, AccountDraft{Operation: "access", TargetID: target.ID, Role: "owner", Disabled: true}, "synthetic persistent identity fixture")
			if e != nil {
				t.Fatal(e)
			}
			g.writer = &failingWriter{path: g.path, at: 1, after: after}
			if _, e = g.ExecuteAccountChange(p, plan.ID, "unknown-access-key"); e == nil || e.Error() != "outcome_unknown" {
				t.Fatal(e)
			}
			path := g.path
			g.Close()
			reopened, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			defer reopened.Close()
			fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "reopened-access-session")
			if e != nil {
				t.Fatal(e)
			}
			_, e = reopened.ExecuteAccountChange(fresh, plan.ID, "unknown-access-key")
			if after {
				if e != nil || len(reopened.state.Jobs) != 1 {
					t.Fatal("committed receipt lost/replayed", e)
				}
			} else if e == nil || e.Error() != "plan_missing" || len(reopened.state.Jobs) != 0 {
				t.Fatal("uncommitted change replayed", e)
			}
		})
	}
}

func TestAccountBindingsAdmitFullIdentityMetadataBounds(t *testing.T) {
	g, p, target := accessGateway(t)
	scopes := make([]string, 128)
	for i := range scopes {
		scopes[i] = fmt.Sprintf("synthetic-service-%03d", i)
	}
	account := target
	account.ID = ""
	account.Revision = 0
	account.AuthVersion = 0
	account.Scoped = true
	account.ServiceNames = scopes
	b, e := g.state.Identity.Apply(p.Actor, g.state.Identity.Version(), identity.Change{Operation: "update", TargetID: target.ID, Account: account})
	if e != nil {
		t.Fatal(e)
	}
	// Install the immutable aggregate in this isolated fixture before any pending plans.
	g.mu.Lock()
	g.state.Identity = &b
	g.mu.Unlock()
	targetPrincipal, e := g.AuthenticateIdentity(target.Username, "synthetic persistent identity fixture", "full-scoped-session")
	if e != nil {
		t.Fatal(e)
	}
	name := strings.Repeat("𠮷", 80)
	plan, e := g.PreviewAccountChange(targetPrincipal, AccountDraft{Operation: "profile", DisplayName: name}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal("valid full-size profile binding rejected", e)
	}
	if _, e = g.ExecuteAccountChange(targetPrincipal, plan.ID, "full-profile-key"); e != nil {
		t.Fatal(e)
	}
	access, e := g.PreviewAccountChange(p, AccountDraft{Operation: "access", TargetID: target.ID, Role: "viewer"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal("valid full-size access binding rejected", e)
	}
	if _, e = g.ExecuteAccountChange(p, access.ID, "full-access-key"); e != nil {
		t.Fatal(e)
	}
}

func TestDemotedActorCannotReplayAdministrativeReceipt(t *testing.T) {
	g, p, _ := accessGateway(t)
	plan, e := g.PreviewAccountChange(p, AccountDraft{Operation: "access", TargetID: p.Actor, Role: "viewer"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(p, plan.ID, "self-demotion-key"); e != nil {
		t.Fatal(e)
	}
	viewer, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "demoted-session")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(viewer, plan.ID, "self-demotion-key"); e == nil || e.Error() != "forbidden" {
		t.Fatal("administrative receipt leaked after demotion", e)
	}
}

func TestAccountAccessListExcludesDeletedTombstones(t *testing.T) {
	g, p, target := accessGateway(t)
	b, e := g.state.Identity.Apply(p.Actor, g.state.Identity.Version(), identity.Change{Operation: "delete", TargetID: target.ID})
	if e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	g.state.Identity = &b
	g.mu.Unlock()
	list, e := g.ReadAccounts(p)
	if e != nil || len(list.Accounts) != 1 || list.Accounts[0].Deleted {
		t.Fatal("non-editable tombstone entered account editor", e, len(list.Accounts))
	}
}
