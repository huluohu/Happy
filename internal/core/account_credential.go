package core

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/identity"
	"slices"
)

func (g *Gateway) credentialMetadataLocked(p Principal, draft AccountDraft) (identity.Account, identity.Account, error) {
	reject := func(code string) (identity.Account, identity.Account, error) {
		return identity.Account{}, identity.Account{}, fail(code)
	}
	if e := g.authorizeLocked(p, true); e != nil {
		return reject(e.Error())
	}
	if p.Scoped {
		return reject("forbidden")
	}
	if g.closed {
		return reject("closed")
	}
	if g.state.WriteBlocked {
		return reject("recovery_required")
	}
	if g.state.Identity == nil {
		return reject("profile_unavailable")
	}
	if g.accountPolicy.Info().Fingerprint == "" {
		return reject("password_policy_unavailable")
	}
	if draft.Operation == "create" {
		after := identity.Account{Username: draft.Username, DisplayName: draft.DisplayName, Role: draft.Role, Scoped: draft.Scoped, ServiceNames: slices.Clone(draft.ServiceNames), Disabled: draft.Disabled}
		if draft.TargetID != "" || !identity.ValidNewAccount(after) {
			return reject("identity_invalid")
		}
		accounts := g.state.Identity.Accounts()
		if len(accounts) >= 128 {
			return reject("identity_capacity")
		}
		for _, a := range accounts {
			if a.Username == after.Username {
				return reject("username_exists")
			}
		}
		for _, name := range after.ServiceNames {
			found := false
			for _, service := range g.state.Services {
				if service.Name == name {
					found = true
					break
				}
			}
			if !found {
				return reject("scope_service_missing")
			}
		}
		if after.ServiceNames == nil {
			after.ServiceNames = []string{}
		}
		return identity.Account{ServiceNames: []string{}}, after, nil
	}
	if draft.Operation != "password" || draft.Username != "" || draft.DisplayName != "" || draft.Role != "" || draft.Scoped || len(draft.ServiceNames) > 0 || draft.Disabled {
		return reject("account_operation_unavailable")
	}
	for _, a := range g.state.Identity.Accounts() {
		if a.ID == draft.TargetID && !a.Deleted {
			return a, a, nil
		}
	}
	return reject("account_missing")
}
func (g *Gateway) credentialCandidateLocked(p Principal, draft AccountDraft, verifier identity.Verifier, reserved string) (identity.Book, identity.Account, identity.Account, error) {
	before, after, e := g.credentialMetadataLocked(p, draft)
	if e != nil {
		return identity.Book{}, before, after, e
	}
	change := identity.Change{Operation: "update", TargetID: before.ID, Account: after, Verifier: verifier}
	if draft.Operation == "create" {
		change.Operation = "create"
		change.TargetID = ""
		change.ReservedID = reserved
	} else {
		change.Account.ID = ""
		change.Account.Revision = 0
		change.Account.AuthVersion = 0
	}
	book, e := g.state.Identity.Apply(p.Actor, g.state.Identity.Version(), change)
	if e != nil {
		return identity.Book{}, before, after, fail(e.Error())
	}
	target := before.ID
	if draft.Operation == "create" {
		target = reserved
	}
	for _, a := range book.Accounts() {
		if a.ID == target {
			return book, before, a, nil
		}
	}
	return identity.Book{}, before, after, fail("identity_invalid")
}
func (g *Gateway) PreviewAccountCredential(p Principal, draft AccountDraft, currentPassword, newPassword string) (AccountPlan, error) {
	return g.previewAccountCredentialWith(p, draft, currentPassword, newPassword, func(passwords *identity.Passwords, password string) (identity.Verifier, error) {
		return passwords.Hash(password)
	})
}

// Private derivation seam enables deterministic post-hash authority tests. No
// HTTP/config/model caller can choose it; production always uses the policy.
func (g *Gateway) previewAccountCredentialWith(p Principal, draft AccountDraft, currentPassword, newPassword string, derive func(*identity.Passwords, string) (identity.Verifier, error)) (AccountPlan, error) {
	draft.ServiceNames = slices.Clone(draft.ServiceNames)
	g.mu.Lock()
	_, target, e := g.credentialMetadataLocked(p, draft)
	if e != nil {
		g.mu.Unlock()
		return AccountPlan{}, e
	}
	version, config := g.state.Identity.Version(), g.state.Version
	policy := g.accountPolicy
	fingerprint := policy.Info().Fingerprint
	g.mu.Unlock()
	e = g.ReauthenticateIdentity(p, currentPassword)
	if e != nil {
		if e.Error() == "password_busy" {
			return AccountPlan{}, fail("password_busy")
		}
		return AccountPlan{}, fail("reauth_failed")
	}
	verifier, e := derive(policy.PasswordsFor(target.Username, target.DisplayName), newPassword)
	if e != nil {
		switch e.Error() {
		case "password_invalid", "password_blocked", "password_busy", "password_policy_unavailable", "password_entropy_failed":
			return AccountPlan{}, fail(e.Error())
		default:
			return AccountPlan{}, fail("password_invalid")
		}
	}
	raw, e := verifier.MarshalPrivate()
	if e != nil {
		return AccountPlan{}, fail("identity_invalid")
	}
	defer clear(raw)
	g.mu.Lock()
	defer g.mu.Unlock()
	if e = g.authorizeLocked(p, true); e != nil {
		return AccountPlan{}, e
	}
	if g.closed {
		return AccountPlan{}, fail("closed")
	}
	if g.state.Identity == nil || g.state.Identity.Version() != version {
		return AccountPlan{}, fail("identity_conflict")
	}
	if g.state.Version != config {
		return AccountPlan{}, fail("config_conflict")
	}
	if g.accountPolicy.Info().Fingerprint != fingerprint {
		return AccountPlan{}, fail("password_policy_unavailable")
	}
	reserved := ""
	operation := passwordAccountOperation
	if draft.Operation == "create" {
		reserved = identity.NewAccountID()
		operation = createAccountOperation
	}
	candidate, before, after, e := g.credentialCandidateLocked(p, draft, verifier, reserved)
	if e != nil {
		return AccountPlan{}, e
	}
	return g.retainAccountApprovalLocked(p, operation, candidate, before, after, version, config, fingerprint, raw)
}
func (g *Gateway) credentialBookForPlanLocked(p Principal, plan AccountPlan, verifier identity.Verifier) (identity.Book, error) {
	draft := AccountDraft{Operation: "password", TargetID: plan.Before.ID}
	reserved := ""
	if plan.Operation == createAccountOperation {
		reserved = plan.After.ID
		draft = AccountDraft{Operation: "create", Username: plan.After.Username, DisplayName: plan.After.DisplayName, Role: plan.After.Role, Scoped: plan.After.Scoped, ServiceNames: slices.Clone(plan.After.ServiceNames), Disabled: plan.After.Disabled}
	}
	book, before, after, e := g.credentialCandidateLocked(p, draft, verifier, reserved)
	if e != nil {
		return identity.Book{}, e
	}
	actual, _ := json.Marshal(struct{ Before, After identity.Account }{before, after})
	expected, _ := json.Marshal(struct{ Before, After identity.Account }{plan.Before, plan.After})
	if !bytes.Equal(actual, expected) {
		return identity.Book{}, fail("approval_binding")
	}
	return book, nil
}
