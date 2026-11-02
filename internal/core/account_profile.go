package core

import "time"

type ProfileReceipt struct {
	SessionSelection *SessionSelection `json:"sessionSelection,omitempty"`
	ID               string            `json:"id"`
	PlanID           string            `json:"planId"`
	Status           string            `json:"status"`
	Code             string            `json:"code,omitempty"`
	At               time.Time         `json:"at"`
}
type ProfileState struct {
	Username        string           `json:"username"`
	DisplayName     string           `json:"displayName"`
	Revision        uint64           `json:"revision"`
	IdentityVersion uint64           `json:"identityVersion"`
	Jobs            []ProfileReceipt `json:"jobs"`
	More            bool             `json:"more"`
}

func (g *Gateway) ReadProfile(p Principal) (ProfileState, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, false); e != nil {
		return ProfileState{}, e
	}
	if g.closed {
		return ProfileState{}, fail("closed")
	}
	if g.state.Identity == nil {
		return ProfileState{}, fail("profile_unavailable")
	}
	account, e := g.state.Identity.Resolve(p.Actor, p.AuthVersion)
	if e != nil {
		return ProfileState{}, fail("unauthorized")
	}
	out := ProfileState{Username: account.Username, DisplayName: account.DisplayName, Revision: account.Revision, IdentityVersion: g.state.Identity.Version(), Jobs: []ProfileReceipt{}}
	for i := len(g.state.Jobs) - 1; i >= 0; i-- {
		job := g.state.Jobs[i]
		if job.Actor != p.Actor || job.Operation != profileOperation || job.Service != "" {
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
		out.Jobs = append(out.Jobs, ProfileReceipt{ID: job.ID, PlanID: job.PlanID, Status: status, Code: code, At: job.At})
	}
	return out, nil
}
