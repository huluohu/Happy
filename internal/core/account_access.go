package core

import (
	"happy.local/happy/internal/identity"
	"slices"
)

type AccountsState struct {
	CanWriteCredentials bool                         `json:"canWriteCredentials"`
	PasswordPolicy      *identity.PasswordPolicyInfo `json:"passwordPolicy,omitempty"`
	Accounts            []identity.Account           `json:"accounts"`
	IdentityVersion     uint64                       `json:"identityVersion"`
}

func (g *Gateway) ReadAccounts(p Principal) (AccountsState, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, true); e != nil {
		return AccountsState{}, e
	}
	if p.Scoped {
		return AccountsState{}, fail("forbidden")
	}
	if g.closed {
		return AccountsState{}, fail("closed")
	}
	if g.state.Identity == nil {
		return AccountsState{}, fail("profile_unavailable")
	}
	accounts := []identity.Account{}
	for _, a := range g.state.Identity.Accounts() {
		if !a.Deleted {
			accounts = append(accounts, a)
		}
	}
	out := AccountsState{Accounts: accounts, IdentityVersion: g.state.Identity.Version()}
	if info := g.accountPolicy.Info(); info.Fingerprint != "" {
		out.CanWriteCredentials = true
		out.PasswordPolicy = &info
	}
	return out, nil
}
func (g *Gateway) accessCandidateLocked(p Principal, draft AccountDraft) (identity.Book, identity.Account, identity.Account, error) {
	reject := func(code string) (identity.Book, identity.Account, identity.Account, error) {
		return identity.Book{}, identity.Account{}, identity.Account{}, fail(code)
	}
	if e := g.authorizeLocked(p, true); e != nil {
		return reject(e.Error())
	}
	if p.Scoped {
		return reject("forbidden")
	}
	if draft.Username != "" || draft.DisplayName != "" || (draft.Operation != "access" && draft.Operation != "scope") || (draft.Operation == "access" && (draft.Scoped || len(draft.ServiceNames) > 0 || (draft.Role != "owner" && draft.Role != "viewer"))) || (draft.Operation == "scope" && (draft.Role != "" || draft.Disabled)) {
		return reject("identity_invalid")
	}
	var before identity.Account
	for _, a := range g.state.Identity.Accounts() {
		if a.ID == draft.TargetID && !a.Deleted {
			before = a
			break
		}
	}
	if before.ID == "" {
		return reject("account_missing")
	}
	if (draft.Operation == "access" && before.Role == draft.Role && before.Disabled == draft.Disabled) || (draft.Operation == "scope" && before.Scoped == draft.Scoped && slices.Equal(before.ServiceNames, draft.ServiceNames)) {
		return reject("identity_unchanged")
	}
	after := before
	if draft.Operation == "access" {
		after.Role = draft.Role
		after.Disabled = draft.Disabled
	} else {
		after.Scoped = draft.Scoped
		after.ServiceNames = slices.Clone(draft.ServiceNames)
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
	}
	after.ID = ""
	after.Revision = 0
	after.AuthVersion = 0
	next, e := g.state.Identity.Apply(p.Actor, g.state.Identity.Version(), identity.Change{Operation: "update", TargetID: before.ID, Account: after})
	if e != nil {
		return reject(e.Error())
	}
	for _, a := range next.Accounts() {
		if a.ID == before.ID {
			return next, before, a, nil
		}
	}
	return reject("identity_invalid")
}
