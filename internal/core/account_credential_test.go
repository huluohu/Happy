package core

import (
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/identity"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const newSyntheticSecret = "independent newly chosen fixture secret"

func credentialGateway(t *testing.T) (*Gateway, Principal) {
	t.Helper()
	policy, e := identity.ParsePasswordPolicy([]byte(syntheticAccountPolicy))
	if e != nil {
		t.Fatal(e)
	}
	g, e := OpenWithOptions(filepath.Join(t.TempDir(), "state.json"), OpenOptions{PasswordPolicy: policy})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { g.Close() })
	if e = g.installIdentity(fixtureIdentity(t)); e != nil {
		t.Fatal(e)
	}
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "credential-owner-session")
	if e != nil {
		t.Fatal(e)
	}
	return g, p
}
func TestApprovedAccountCreationReservesIdentityAndNeverPublishesSecret(t *testing.T) {
	g, p := credentialGateway(t)
	draft := AccountDraft{Operation: "create", Username: "new-fixture", DisplayName: "New fixture", Role: "viewer", Scoped: true, ServiceNames: []string{}}
	plan, e := g.PreviewAccountCredential(p, draft, "synthetic persistent identity fixture", newSyntheticSecret)
	if e != nil {
		t.Fatal(e)
	}
	if plan.Operation != "identity.create" || plan.Before.ID != "" || len(plan.After.ID) != 64 || plan.After.Username != "new-fixture" || plan.PasswordPolicy == "" {
		t.Fatal("wrong nonsecret create review")
	}
	if _, e = g.AuthenticateIdentity("new-fixture", newSyntheticSecret, "before-confirm"); e == nil {
		t.Fatal("preview created account")
	}
	raw, _ := json.Marshal(plan)
	for _, secret := range []string{newSyntheticSecret, "synthetic persistent identity fixture", "$argon2id$", g.accountPlans[plan.ID].reference} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("secret escaped public plan")
		}
	}
	job, e := g.ExecuteAccountChange(p, plan.ID, "create-fixture-key")
	if e != nil || job.Status != "succeeded" {
		t.Fatal(e)
	}
	created, e := g.AuthenticateIdentity("new-fixture", newSyntheticSecret, "after-confirm")
	if e != nil || created.Actor != plan.After.ID || created.Role != "viewer" {
		t.Fatal("reserved creation not committed exactly", e)
	}
	repeat, e := g.ExecuteAccountChange(p, plan.ID, "create-fixture-key")
	if e != nil || repeat.ID != job.ID || len(g.state.Identity.Accounts()) != 2 {
		t.Fatal("creation repeated", e)
	}
	public, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	if len(public.Jobs) != 1 || public.Jobs[0].Operation != "identity.create" {
		t.Fatal("credential receipt operation lost")
	}
	page, err := g.QueryAudit(p, AuditQuery{Action: "identity.create"})
	if err != nil || len(page.Entries) != 1 {
		t.Fatal("credential audit unavailable", err)
	}
	raw, _ = json.Marshal(public)
	if strings.Contains(string(raw), newSyntheticSecret) || strings.Contains(string(raw), "$argon2id$") {
		t.Fatal("secret in public receipt/state")
	}
	if _, e = g.PreviewAccountCredential(p, draft, "synthetic persistent identity fixture", newSyntheticSecret); e == nil || e.Error() != "username_exists" {
		t.Fatal("duplicate username admitted", e)
	}
}
func TestPasswordWriteRevokesOldSessionsAndBoundPendingApprovals(t *testing.T) {
	g, p := credentialGateway(t)
	pending, e := g.PreviewAccountChange(p, AccountDraft{Operation: "profile", DisplayName: "Unexecuted profile"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.PreviewAccountCredential(p, AccountDraft{Operation: "password", TargetID: p.Actor}, "synthetic persistent identity fixture", newSyntheticSecret)
	if e != nil {
		t.Fatal(e)
	}
	if plan.Operation != "identity.password" || plan.After.AuthVersion != p.AuthVersion+1 || plan.After.Username != plan.Before.Username {
		t.Fatal("wrong credential-only review")
	}
	if _, e = g.ExecuteAccountChange(p, plan.ID, "password-fixture-key"); e != nil {
		t.Fatal(e)
	}
	if e = g.CheckPrincipal(p); e == nil {
		t.Fatal("old session authorized after password change")
	}
	if _, e = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "old-secret"); e == nil {
		t.Fatal("old password still works")
	}
	fresh, e := g.AuthenticateIdentity("fixture-owner", newSyntheticSecret, "new-secret")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(fresh, pending.ID, "old-profile-key"); e == nil {
		t.Fatal("old proof survived credential change")
	}
	if _, e = g.ExecuteAccountChange(fresh, plan.ID, "password-fixture-key"); e != nil {
		t.Fatal("new owner cannot reconcile own original receipt", e)
	}
}
func TestCredentialWritesRequirePolicyReauthAndSingleUseSecret(t *testing.T) {
	missing, p := profileGateway(t)
	if _, e := missing.PreviewAccountCredential(p, AccountDraft{Operation: "password", TargetID: p.Actor}, "synthetic persistent identity fixture", newSyntheticSecret); e == nil || e.Error() != "password_policy_unavailable" {
		t.Fatal("missing policy accepted", e)
	}
	g, p := credentialGateway(t)
	if _, e := g.PreviewAccountCredential(p, AccountDraft{Operation: "password", TargetID: p.Actor}, "wrong fixture secret", newSyntheticSecret); e == nil || e.Error() != "reauth_failed" {
		t.Fatal("missing reauth", e)
	}
	if _, e := g.PreviewAccountCredential(p, AccountDraft{Operation: "password", TargetID: p.Actor}, "synthetic persistent identity fixture", "synthetic known blocked value"); e == nil || e.Error() != "password_blocked" {
		t.Fatal("blocked secret accepted", e)
	}
	now := time.Now()
	g.now = func() time.Time { return now }
	plan, e := g.PreviewAccountCredential(p, AccountDraft{Operation: "password", TargetID: p.Actor}, "synthetic persistent identity fixture", newSyntheticSecret)
	if e != nil {
		t.Fatal(e)
	}
	if e = g.CancelAccountChange(p, plan.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(p, plan.ID, "cancelled-secret"); e == nil || e.Error() != "cancelled" {
		t.Fatal(e)
	}
	plan, e = g.PreviewAccountCredential(p, AccountDraft{Operation: "password", TargetID: p.Actor}, "synthetic persistent identity fixture", newSyntheticSecret)
	if e != nil {
		t.Fatal(e)
	}
	now = now.Add(3 * time.Minute)
	if _, e = g.ExecuteAccountChange(p, plan.ID, "expired-secret"); e == nil || e.Error() != "approval_expired" {
		t.Fatal("expired secret consumed", e)
	}
	if _, e = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "unchanged-secret"); e != nil {
		t.Fatal("cancel/expiry changed password", e)
	}
}

func TestCredentialApprovalRechecksAuthorityAfterSecretDerivation(t *testing.T) {
	for _, kind := range []string{"identity", "authority", "config", "policy", "closed"} {
		t.Run(kind, func(t *testing.T) {
			g, p := credentialGateway(t)
			_, e := g.previewAccountCredentialWith(p, AccountDraft{Operation: "password", TargetID: p.Actor}, "synthetic persistent identity fixture", newSyntheticSecret, func(passwords *identity.Passwords, value string) (identity.Verifier, error) {
				verifier, err := passwords.Hash(value)
				if err != nil {
					return verifier, err
				}
				if kind == "closed" {
					g.Close()
					return verifier, nil
				}
				g.mu.Lock()
				defer g.mu.Unlock()
				switch kind {
				case "identity":
					b, err := g.state.Identity.ApplyProfile(p.Actor, g.state.Identity.Version(), "Changed during derivation")
					if err != nil {
						t.Fatal(err)
					}
					g.state.Identity = &b
				case "authority":
					a := g.state.Identity.Accounts()[0]
					a.ID = ""
					a.Revision = 0
					a.AuthVersion = 0
					b, err := g.state.Identity.Apply(p.Actor, g.state.Identity.Version(), identity.Change{Operation: "update", TargetID: p.Actor, Account: a})
					if err != nil {
						t.Fatal(err)
					}
					g.state.Identity = &b
				case "config":
					g.state.Version++
				case "policy":
					g.accountPolicy = nil
				}
				return verifier, nil
			})
			if e == nil || len(g.accountPlans) != 0 || len(g.state.Jobs) != 0 {
				t.Fatal("late credential approval survived changed authority", kind, e)
			}
		})
	}
}
func TestCredentialUnknownSaveAndRestartNeverReplaySecret(t *testing.T) {
	for _, operation := range []string{"create", "password"} {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/%t", operation, after), func(t *testing.T) {
				g, p := credentialGateway(t)
				draft := AccountDraft{Operation: "password", TargetID: p.Actor}
				if operation == "create" {
					draft = AccountDraft{Operation: "create", Username: "recovered-fixture", DisplayName: "Recoverable fixture", Role: "viewer", Scoped: true}
				}
				plan, e := g.PreviewAccountCredential(p, draft, "synthetic persistent identity fixture", newSyntheticSecret)
				if e != nil {
					t.Fatal(e)
				}
				g.writer = &failingWriter{path: g.path, at: 1, after: after}
				if _, e = g.ExecuteAccountChange(p, plan.ID, "uncertain-credential-key"); e == nil || e.Error() != "outcome_unknown" {
					t.Fatal("unknown secret save not fenced", e)
				}
				if !g.state.WriteBlocked || g.CheckPrincipal(p) == nil {
					t.Fatal("uncertain credential store remained usable")
				}
				path := g.path
				g.Close()
				reopened, e := Open(path)
				if e != nil {
					t.Fatal(e)
				}
				defer reopened.Close()
				loginSecret := "synthetic persistent identity fixture"
				if after && operation == "password" {
					loginSecret = newSyntheticSecret
				}
				fresh, e := reopened.AuthenticateIdentity("fixture-owner", loginSecret, "reopened-credential-session")
				if e != nil {
					t.Fatal(e)
				}
				receipt, e := reopened.ExecuteAccountChange(fresh, plan.ID, "uncertain-credential-key")
				if after {
					if e != nil || receipt.Status != "succeeded" || len(reopened.state.Jobs) != 1 {
						t.Fatal("committed credential lost/replayed", e)
					}
				} else if e == nil || e.Error() != "plan_missing" || len(reopened.state.Jobs) != 0 {
					t.Fatal("uncommitted credential replayed", e)
				}
				if operation == "create" {
					_, e = reopened.AuthenticateIdentity("recovered-fixture", newSyntheticSecret, "recovered-created-session")
					if (e == nil) != after {
						t.Fatal("created identity inconsistent with atomic receipt", e)
					}
				}
			})
		}
	}
}
