package core

import "happy.local/happy/internal/identity"

const selfSessionsOperation = "identity.sessions.self"
const adminSessionsOperation = "identity.sessions.admin"

func selfAccountOperation(op string) bool {
	if op == passkeyEnrollOperation || op == passkeyDeleteOperation {
		return true
	}
	return op == profileOperation || op == selfSessionsOperation || op == selectedSelfSessionsOperation
}

type SessionSubject struct {
	Sessions        []ManagementSession `json:"sessions"`
	Account         identity.Account    `json:"account"`
	IdentityVersion uint64              `json:"identityVersion"`
	Jobs            []ProfileReceipt    `json:"jobs"`
	More            bool                `json:"more"`
}

func (g *Gateway) sessionSubjectLocked(p Principal, targetID string) (identity.Account, error) {
	if e := g.authorizeLocked(p, false); e != nil {
		return identity.Account{}, e
	}
	if g.closed {
		return identity.Account{}, fail("closed")
	}
	if g.state.Identity == nil {
		return identity.Account{}, fail("profile_unavailable")
	}
	if targetID == "" {
		targetID = p.Actor
	}
	if targetID != p.Actor && (p.Role != "owner" || p.Scoped) {
		return identity.Account{}, fail("forbidden")
	}
	for _, a := range g.state.Identity.Accounts() {
		if a.ID == targetID && !a.Deleted {
			return a, nil
		}
	}
	return identity.Account{}, fail("account_missing")
}
func (g *Gateway) ReadSessionSubject(p Principal, targetID string) (SessionSubject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	a, e := g.sessionSubjectLocked(p, targetID)
	if e != nil {
		return SessionSubject{}, e
	}
	out := SessionSubject{Sessions: g.managementSessionsLocked(p, a.ID), Account: a, IdentityVersion: g.state.Identity.Version(), Jobs: []ProfileReceipt{}}
	for i := len(g.state.Jobs) - 1; i >= 0; i-- {
		job := g.state.Jobs[i]
		if job.Actor != p.Actor || job.Service != "" || (job.Operation != selfSessionsOperation && job.Operation != selectedSelfSessionsOperation && !((job.Operation == adminSessionsOperation || job.Operation == selectedAdminSessionsOperation) && p.Role == "owner" && !p.Scoped)) {
			continue
		}
		if len(out.Jobs) == 20 {
			out.More = true
			break
		}
		status, code := job.Status, job.Code
		if !auditStatuses[status] {
			status = "redacted"
		}
		if code != "" && code != "persistence_uncertain" && code != "interrupted" {
			code = "redacted"
		}
		out.Jobs = append(out.Jobs, ProfileReceipt{SessionSelection: cloneSessionSelection(job.SessionSelection), ID: job.ID, PlanID: job.PlanID, Status: status, Code: code, At: job.At})
	}
	return out, nil
}
func (g *Gateway) sessionsCandidateLocked(p Principal, draft AccountDraft) (identity.Book, identity.Account, identity.Account, error) {
	reject := func(code string) (identity.Book, identity.Account, identity.Account, error) {
		return identity.Book{}, identity.Account{}, identity.Account{}, fail(code)
	}
	if draft.TargetID == "" || draft.Username != "" || draft.DisplayName != "" || draft.Role != "" || draft.Disabled || draft.Scoped || len(draft.ServiceNames) > 0 {
		return reject("identity_invalid")
	}
	before, e := g.sessionSubjectLocked(p, draft.TargetID)
	if e != nil {
		return reject(e.Error())
	}
	book, e := g.state.Identity.RevokeSessions(p.Actor, before.ID, g.state.Identity.Version())
	if e != nil {
		return reject(e.Error())
	}
	for _, a := range book.Accounts() {
		if a.ID == before.ID {
			return book, before, a, nil
		}
	}
	return reject("identity_invalid")
}
