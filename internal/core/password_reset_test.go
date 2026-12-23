package core

import (
	"path/filepath"
	"strings"
	"testing"

	"happy.local/happy/internal/identity"
)

const custodyPassword = "violet lantern river stone"

// openCustodyTestAt is an enrolled instance with the shipped policy and a
// viewer besides the owner, on the state file given.
func openCustodyTestAt(t *testing.T, path string) (*Gateway, identity.Account, identity.Account) {
	t.Helper()
	policy, e := identity.BuiltinPolicy()
	if e != nil {
		t.Fatal(e)
	}
	g, e := OpenWithOptions(path, OpenOptions{PasswordPolicy: policy})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	if e = g.installIdentity(fixtureIdentity(t)); e != nil {
		t.Fatal(e)
	}
	verifier, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic scoped reader fixture password")
	if e != nil {
		t.Fatal(e)
	}
	owner := g.state.Identity.Accounts()[0]
	if e = g.applyIdentity(owner.ID, g.state.Identity.Version(), identity.Change{
		Operation: "create",
		Account:   identity.Account{Username: "reader", DisplayName: "Reader", Role: "viewer", Scoped: true, ServiceNames: []string{}},
		Verifier:  verifier,
	}); e != nil {
		t.Fatal(e)
	}
	var viewer identity.Account
	for _, a := range g.state.Identity.Accounts() {
		if a.Username == "reader" {
			viewer = a
		}
	}
	return g, owner, viewer
}

func openCustodyTest(t *testing.T) (*Gateway, identity.Account, identity.Account) {
	t.Helper()
	return openCustodyTestAt(t, filepath.Join(t.TempDir(), "state.json"))
}

func TestCustodyResetChangesAPasswordAndEndsItsSessions(t *testing.T) {
	g, _, _ := openCustodyTest(t)
	old, e := g.AuthenticateIdentity("reader", "synthetic scoped reader fixture password", "reader-session")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ResetAccountPasswordByCustody("reader", custodyPassword); e != nil {
		t.Fatal(e)
	}
	// The new password signs in, the old one is refused.
	if _, e = g.AuthenticateIdentity("reader", custodyPassword, "reader-new"); e != nil {
		t.Fatal(e)
	}
	if _, e = g.AuthenticateIdentity("reader", "synthetic scoped reader fixture password", "reader-again"); e == nil || e.Error() != "unauthorized" {
		t.Fatal("the old password still signed in", e)
	}
	// The session the member held is over, not left dangling.
	if e = g.CheckPrincipal(old); e == nil {
		t.Fatal("a reset member kept a live session")
	}
	// The receipt is in the history like any credential change.
	principal, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "owner-session")
	if e != nil {
		t.Fatal(e)
	}
	view, e := g.Snapshot(principal)
	if e != nil || len(view.Jobs) == 0 {
		t.Fatalf("history: %v", e)
	}
	found := false
	for _, j := range view.Jobs {
		if j.Operation == passwordAccountOperation && j.Status == "succeeded" {
			found = true
		}
	}
	if !found {
		t.Fatal("no password receipt in the history")
	}
}

func TestCustodyResetSurvivesAReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	g, _, _ := openCustodyTestAt(t, path)
	if _, e := g.ResetAccountPasswordByCustody("fixture-owner", custodyPassword); e != nil {
		t.Fatal(e)
	}
	g.Close()
	policy, e := identity.BuiltinPolicy()
	if e != nil {
		t.Fatal(e)
	}
	reopened, e := OpenWithOptions(path, OpenOptions{PasswordPolicy: policy})
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	if _, e = reopened.AuthenticateIdentity("fixture-owner", custodyPassword, "reopened"); e != nil {
		t.Fatal(e)
	}
}

func TestCustodyResetRefusesWhatItMustNotDo(t *testing.T) {
	g, _, _ := openCustodyTest(t)
	g.mu.Lock()
	jobs, audit := len(g.state.Jobs), len(g.state.Audit)
	g.mu.Unlock()
	for _, tc := range []struct {
		name, username, password, want string
	}{
		{"unknown username", "nobody-here", custodyPassword, "identity_invalid"},
		{"short password", "reader", "short", "password_invalid"},
		{"weak password", "reader", "passwordpassword", "password_blocked"},
		{"password naming the member", "reader", "reader amber lantern stones", "password_blocked"},
	} {
		if _, e := g.ResetAccountPasswordByCustody(tc.username, tc.password); e == nil || e.Error() != tc.want {
			t.Fatalf("%s: %v, want %s", tc.name, e, tc.want)
		}
	}
	// Nothing was written for any of them.
	if _, e := g.AuthenticateIdentity("reader", "synthetic scoped reader fixture password", "reader-again"); e != nil {
		t.Fatal("a refused reset changed the password", e)
	}
	g.mu.Lock()
	afterJobs, afterAudit := len(g.state.Jobs), len(g.state.Audit)
	g.mu.Unlock()
	if afterJobs != jobs || afterAudit != audit {
		t.Fatalf("a refused reset wrote history: %d/%d then %d/%d", jobs, audit, afterJobs, afterAudit)
	}
}

func TestCustodyResetNeedsAnEnrolledUnblockedInstance(t *testing.T) {
	fresh := openTest(t)
	if _, e := fresh.ResetAccountPasswordByCustody("alice", custodyPassword); e == nil || e.Error() != "identity_uninitialized" {
		t.Fatal("a fresh instance reset a password", e)
	}
	g, _, _ := openCustodyTest(t)
	g.mu.Lock()
	g.state.WriteBlocked = true
	g.mu.Unlock()
	if _, e := g.ResetAccountPasswordByCustody("reader", custodyPassword); e == nil || e.Error() != "recovery_required" {
		t.Fatal("a blocked instance reset a password", e)
	}
	g.mu.Lock()
	g.state.WriteBlocked = false
	g.mu.Unlock()
	g.Close()
	if _, e := g.ResetAccountPasswordByCustody("reader", custodyPassword); e == nil || e.Error() != "closed" {
		t.Fatal("a closed instance reset a password", e)
	}
}

func TestCustodyResetResetsTheOwnerToo(t *testing.T) {
	g, _, _ := openCustodyTest(t)
	if _, e := g.ResetAccountPasswordByCustody("fixture-owner", custodyPassword); e != nil {
		t.Fatal(e)
	}
	if _, e := g.AuthenticateIdentity("fixture-owner", custodyPassword, "owner-new"); e != nil {
		t.Fatal(e)
	}
	// The viewer was untouched.
	if _, e := g.AuthenticateIdentity("reader", "synthetic scoped reader fixture password", "reader-again"); e != nil {
		t.Fatal(e)
	}
}

func TestCustodyResetWithoutANameTakesTheSoleMember(t *testing.T) {
	policy, e := identity.BuiltinPolicy()
	if e != nil {
		t.Fatal(e)
	}
	g, e := OpenWithOptions(filepath.Join(t.TempDir(), "state.json"), OpenOptions{PasswordPolicy: policy})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	if e := g.installIdentity(fixtureIdentity(t)); e != nil {
		t.Fatal(e)
	}
	name, e := g.ResetAccountPasswordByCustody("", custodyPassword)
	if e != nil || name.Username != "fixture-owner" {
		t.Fatalf("the sole member: %q, %v", name.Username, e)
	}
	if _, e = g.AuthenticateIdentity("fixture-owner", custodyPassword, "owner-new"); e != nil {
		t.Fatal(e)
	}
	// With two members there is nothing to guess from.
	g2, _, _ := openCustodyTest(t)
	if _, e = g2.ResetAccountPasswordByCustody("", custodyPassword); e == nil || e.Error() != "identity_invalid" {
		t.Fatalf("an ambiguous instance resolved a member: %v", e)
	}
}

func TestCustodyResetRejectsAmbiguousInput(t *testing.T) {
	g, _, _ := openCustodyTest(t)
	// A misspelled or unknown name is refused even though a sole member exists.
	for _, username := range []string{" reader ", "READER", "nobody-here"} {
		if _, e := g.ResetAccountPasswordByCustody(username, custodyPassword); e == nil || e.Error() != "identity_invalid" {
			t.Fatalf("%q accepted: %v", username, e)
		}
	}
	if _, e := g.ResetAccountPasswordByCustody("reader", strings.Repeat("k", 129)); e == nil || e.Error() != "password_invalid" {
		t.Fatalf("an over-long password was admitted: %v", e)
	}
}
