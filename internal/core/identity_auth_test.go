package core

import (
	"happy.local/happy/internal/identity"
	"testing"
)

func TestFreshStateIsInSetupMode(t *testing.T) {
	g := openTest(t)
	defer g.Close()
	if g.AuthenticationMode() != "setup" {
		t.Fatal("a state without any account is not in setup mode", g.AuthenticationMode())
	}
	if _, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "synthetic-session"); e == nil {
		t.Fatal("login without enrolled identity")
	}
}

func TestIdentityPasswordLoginProjectsLivePrincipal(t *testing.T) {
	g := openTest(t)
	if g.AuthenticationMode() != "setup" {
		t.Fatal("wrong initial mode")
	}
	book := fixtureIdentity(t)
	if e := g.installIdentity(book); e != nil {
		t.Fatal(e)
	}
	if g.AuthenticationMode() != "local-account" {
		t.Fatal("wrong enrolled mode")
	}
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "synthetic-session")
	if e != nil {
		t.Fatal(e)
	}
	a := book.Accounts()[0]
	if p.Actor != a.ID || p.Role != "owner" || p.IdentityEpoch != book.Epoch() || p.AuthVersion != 1 || p.Session != "synthetic-session" {
		t.Fatal("principal not derived from stored identity")
	}
	profile, e := g.CurrentIdentity(p)
	if e != nil || profile.Username != "fixture-owner" || profile.DisplayName != "Fixture owner" || profile.Kind != "local-account" {
		t.Fatal("wrong identity projection", profile, e)
	}
	for _, name := range []string{"fixture-owner", "absent"} {
		if _, e := g.AuthenticateIdentity(name, "wrong synthetic password", "synthetic-other-session"); e == nil || e.Error() != "unauthorized" {
			t.Fatal("non-generic failed login", e)
		}
	}
	if e = g.applyIdentity(a.ID, 1, identity.Change{Operation: "update", TargetID: a.ID, Account: identity.Account{Username: a.Username, DisplayName: "Changed", Role: "owner"}}); e != nil {
		t.Fatal(e)
	}
	if _, e = g.CurrentIdentity(p); e == nil {
		t.Fatal("revoked principal still projects identity")
	}
	p, e = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "synthetic-new-session")
	if e != nil || p.AuthVersion != 2 {
		t.Fatal("current login failed", e)
	}
	g.Close()
	if g.AuthenticationMode() != "recovery" {
		t.Fatal("closed mode permits login")
	}
}

func TestIdentityDisabledUserCannotLogin(t *testing.T) {
	g := openTest(t)
	book := fixtureIdentity(t)
	a := book.Accounts()[0]
	v, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic disabled account fixture")
	if e != nil {
		t.Fatal(e)
	}
	book, e = book.Apply(a.ID, 1, identity.Change{Operation: "create", Account: identity.Account{Username: "disabled-reader", DisplayName: "Disabled", Role: "viewer", Disabled: true}, Verifier: v})
	if e != nil {
		t.Fatal(e)
	}
	if e = g.installIdentity(book); e != nil {
		t.Fatal(e)
	}
	if _, e = g.AuthenticateIdentity("disabled-reader", "synthetic disabled account fixture", "synthetic-session"); e == nil || e.Error() != "unauthorized" {
		t.Fatal("disabled user logged in", e)
	}
}

func TestIdentityChangesDuringPasswordDerivationCannotIssueAuthority(t *testing.T) {
	for _, operation := range []string{"role", "disable", "delete", "password", "epoch"} {
		t.Run(operation, func(t *testing.T) {
			g := openTest(t)
			book := fixtureIdentity(t)
			first := book.Accounts()[0]
			verifier, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic second owner fixture")
			if e != nil {
				t.Fatal(e)
			}
			book, e = book.Apply(first.ID, book.Version(), identity.Change{Operation: "create", Account: identity.Account{Username: "second-owner", DisplayName: "Second", Role: "owner"}, Verifier: verifier})
			if e != nil {
				t.Fatal(e)
			}
			if e = g.installIdentity(book); e != nil {
				t.Fatal(e)
			}
			entered, release := make(chan struct{}), make(chan struct{})
			result := make(chan error, 1)
			go func() {
				_, err := g.authenticateIdentity("synthetic-racing-session", func(snapshot identity.Book) (identity.Account, bool, error) {
					account, ok, err := snapshot.VerifyPassword("fixture-owner", "synthetic persistent identity fixture")
					if err != nil || !ok || account.ID != first.ID {
						t.Error("race premise did not authenticate the stored identity")
					}
					close(entered)
					<-release
					return account, ok, err
				})
				result <- err
			}()
			<-entered
			change := identity.Change{Operation: "update", TargetID: first.ID, Account: identity.Account{Username: first.Username, DisplayName: first.DisplayName, Role: "owner"}}
			switch operation {
			case "role":
				change.Account.Role = "viewer"
			case "disable":
				change.Account.Disabled = true
			case "delete":
				change.Operation = "delete"
			case "password":
				change.Verifier = verifier
			}
			if operation == "epoch" {
				replacement := fixtureIdentity(t)
				g.mu.Lock()
				g.state.Identity = &replacement
				g.mu.Unlock()
			} else if e = g.applyIdentity(first.ID, book.Version(), change); e != nil {
				close(release)
				t.Fatal(e)
			}
			close(release)
			if e = <-result; e == nil || e.Error() != "unauthorized" {
				t.Fatal("stale password result issued authority", operation, e)
			}
		})
	}
}
