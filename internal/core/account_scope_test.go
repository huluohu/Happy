package core

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestAccountScopeApprovedChangeAndImmediateRevocation(t *testing.T) {
	g, p, target := accessGateway(t)
	old, e := g.AuthenticateIdentity(target.Username, "synthetic persistent identity fixture", "scope-old-session")
	if e != nil {
		t.Fatal(e)
	}
	draft := AccountDraft{Operation: "scope", TargetID: target.ID, Scoped: true, ServiceNames: []string{}}
	plan, e := g.PreviewAccountChange(p, draft, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal("scope preview", e)
	}
	if plan.Operation != "identity.scope" || !plan.After.Scoped || plan.After.Role != target.Role || plan.After.AuthVersion != target.AuthVersion+1 {
		t.Fatal("incorrect bound scope", plan)
	}
	if g.CheckPrincipal(old) != nil {
		t.Fatal("preview revoked current authority")
	}
	job, e := g.ExecuteAccountChange(p, plan.ID, "scope-approved")
	if e != nil {
		t.Fatal(e)
	}
	if g.CheckPrincipal(old) == nil {
		t.Fatal("scope mutation retained old session")
	}
	fresh, e := g.AuthenticateIdentity(target.Username, "synthetic persistent identity fixture", "scope-fresh-session")
	if e != nil || !fresh.Scoped || len(fresh.ServiceNames) != 0 {
		t.Fatal("scope not effective", e)
	}
	if _, e = g.ReadAccounts(fresh); e == nil {
		t.Fatal("scoped owner enumerated accounts")
	}
	if _, e = g.ExecuteAccountChange(fresh, plan.ID, "scope-approved"); e == nil {
		t.Fatal("scoped principal replayed owner receipt")
	}
	replay, e := g.ExecuteAccountChange(p, plan.ID, "scope-approved")
	if e != nil || replay.ID != job.ID {
		t.Fatal("idempotent receipt", e)
	}
	if _, e = g.PreviewAccountChange(p, AccountDraft{Operation: "scope", TargetID: p.Actor, Scoped: true}, "synthetic persistent identity fixture"); e == nil || e.Error() != "last_owner" {
		t.Fatal("last owner scope removal", e)
	}
	if _, e = g.PreviewAccountChange(p, draft, "synthetic persistent identity fixture"); e == nil || e.Error() != "identity_unchanged" {
		t.Fatal("unchanged scope", e)
	}
}
func TestAccountScopeRejectsMixedAndUnknownMetadata(t *testing.T) {
	g, p, target := accessGateway(t)
	for _, d := range []AccountDraft{
		{Operation: "scope", TargetID: target.ID, Scoped: true, ServiceNames: []string{"missing"}},
		{Operation: "scope", TargetID: target.ID, Scoped: true, Role: "viewer"},
		{Operation: "scope", TargetID: target.ID, Scoped: true, Disabled: true},
		{Operation: "scope", TargetID: target.ID, Scoped: false, ServiceNames: []string{"missing"}},
	} {
		if _, e := g.PreviewAccountChange(p, d, "synthetic persistent identity fixture"); e == nil {
			t.Fatal("mixed/unknown scope admitted")
		}
	}
}

func TestAccountScopeActualServicesCancelConflictAndRecovery(t *testing.T) {
	for _, unknown := range []string{"none", "before", "after"} {
		t.Run(unknown, func(t *testing.T) {
			g, p, target := accessGateway(t)
			for i, name := range []string{"alpha", "beta"} {
				plan, e := g.Preview(p, Spec{Name: name, Listen: fmt.Sprintf("127.0.0.1:%d", 22000+i), Target: "127.0.0.1:23000", Enabled: false})
				if e != nil {
					t.Fatal(e)
				}
				if _, e = g.Execute(p, plan.ID, "setup-"+name); e != nil {
					t.Fatal(e)
				}
			}
			draft := AccountDraft{Operation: "scope", TargetID: target.ID, Scoped: true, ServiceNames: []string{"alpha"}}
			canceled, e := g.PreviewAccountChange(p, draft, "synthetic persistent identity fixture")
			if e != nil {
				t.Fatal(e)
			}
			if e = g.CancelAccountChange(p, canceled.ID); e != nil {
				t.Fatal(e)
			}
			if _, e = g.ExecuteAccountChange(p, canceled.ID, "cancel-scope"); e == nil || e.Error() != "cancelled" {
				t.Fatal("cancel", e)
			}
			for _, names := range [][]string{{"alpha", "alpha"}, {"missing"}} {
				bad := draft
				bad.ServiceNames = names
				if _, e = g.PreviewAccountChange(p, bad, "synthetic persistent identity fixture"); e == nil {
					t.Fatal("invalid names")
				}
			}
			plan, e := g.PreviewAccountChange(p, draft, "synthetic persistent identity fixture")
			if e != nil {
				t.Fatal(e)
			}
			other, e := g.PreviewAccountChange(p, AccountDraft{Operation: "scope", TargetID: p.Actor, Scoped: true, ServiceNames: []string{"beta"}}, "synthetic persistent identity fixture")
			if e != nil {
				t.Fatal(e)
			}
			if unknown != "none" {
				g.writer = &failingWriter{path: g.path, at: 1, after: unknown == "after"}
			}
			_, e = g.ExecuteAccountChange(p, plan.ID, "scope-save")
			if unknown == "none" {
				if e != nil {
					t.Fatal(e)
				}
				if _, e = g.ExecuteAccountChange(p, other.ID, "stale-scope"); e == nil || e.Error() != "identity_conflict" {
					t.Fatal("concurrent scope", e)
				}
			} else if e == nil || e.Error() != "outcome_unknown" {
				t.Fatal("ambiguous save", e)
			}
			path := g.path
			g.Close()
			reopened, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			defer reopened.Close()
			fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "scope-reopen-owner")
			if e != nil {
				t.Fatal(e)
			}
			receipt, e := reopened.ExecuteAccountChange(fresh, plan.ID, "scope-save")
			if unknown == "before" {
				if e == nil || e.Error() != "plan_missing" {
					t.Fatal("uncommitted scope replayed", e)
				}
			} else {
				if e != nil || receipt.Operation != "identity.scope" {
					t.Fatal("committed receipt missing", e)
				}
				targetSession, e := reopened.AuthenticateIdentity(target.Username, "synthetic persistent identity fixture", "scope-reopen-target")
				if e != nil {
					t.Fatal(e)
				}
				state, e := reopened.PublicState(targetSession)
				if e != nil || len(state.Services) != 1 || state.Services[0].Name != "alpha" {
					t.Fatal("object scope filtering", e)
				}
				raw, _ := json.Marshal(state)
				if strings.Contains(string(raw), "identity.scope") {
					t.Fatal("scoped receipt leak")
				}
				if _, e = reopened.Preview(targetSession, Spec{Name: "beta", Listen: "127.0.0.1:22100", Target: "127.0.0.1:23000"}); e == nil {
					t.Fatal("foreign object write")
				}
			}
		})
	}
}

func TestConcurrentScopeAndDemotionCannotRemoveEveryOwner(t *testing.T) {
	g, p, target := accessGateway(t)
	other, e := g.AuthenticateIdentity(target.Username, "synthetic persistent identity fixture", "scope-other-owner")
	if e != nil {
		t.Fatal(e)
	}
	scope, e := g.PreviewAccountChange(p, AccountDraft{Operation: "scope", TargetID: target.ID, Scoped: true}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	demote, e := g.PreviewAccountChange(other, AccountDraft{Operation: "access", TargetID: p.Actor, Role: "viewer"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i, v := range []struct {
		p  Principal
		id string
	}{{p, scope.ID}, {other, demote.ID}} {
		wg.Add(1)
		go func(p Principal, id string, key int) {
			defer wg.Done()
			_, err := g.ExecuteAccountChange(p, id, fmt.Sprintf("mixed-scope-%d", key))
			errs <- err
		}(v.p, v.id, i)
	}
	wg.Wait()
	close(errs)
	wins := 0
	for err := range errs {
		if err == nil {
			wins++
		}
	}
	owners := 0
	for _, a := range g.state.Identity.Accounts() {
		if a.Role == "owner" && !a.Scoped && !a.Disabled && !a.Deleted {
			owners++
		}
	}
	if wins != 1 || owners != 1 {
		t.Fatal("mixed concurrent owner removal", wins, owners)
	}
}
