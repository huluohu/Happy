package core

import (
	"happy.local/happy/internal/identity"
	"slices"
	"sort"
)

const selectedSelfSessionsOperation = "identity.sessions.selected.self"
const selectedAdminSessionsOperation = "identity.sessions.selected.admin"

func selectedSessionsOperation(op string) bool {
	return op == selectedSelfSessionsOperation || op == selectedAdminSessionsOperation
}

type SessionRevokeDraft struct {
	TargetID  string `json:"targetId"`
	Mode      string `json:"mode"`
	SessionID string `json:"sessionId,omitempty"`
}
type SessionSelection struct {
	Mode          string   `json:"mode"`
	TargetID      string   `json:"targetId"`
	IDs           []string `json:"ids"`
	ActorSelected bool     `json:"actorSelected"`
}
type sessionCapture struct {
	mode, target string
	authorities  []*principalAuthority
}

func cloneSessionSelection(s *SessionSelection) *SessionSelection {
	if s == nil {
		return nil
	}
	copy := *s
	copy.IDs = slices.Clone(s.IDs)
	return &copy
}
func cloneJob(j Job) Job {
	j.CloudflareDNS = copyCloudflareDNSIntent(j.CloudflareDNS)
	j.MCPGrant = mcpAuditCopy(j.MCPGrant)
	if j.Rclone != nil {
		v := *j.Rclone
		j.Rclone = &v
	}
	if j.WOL != nil {
		c := *j.WOL
		j.WOL = &c
	}
	if j.Operation != stunProbeOperation {
		j.STUN = nil
	}
	if j.STUN != nil {
		c := *j.STUN
		j.STUN = &c
	}
	j.SessionSelection = cloneSessionSelection(j.SessionSelection)
	return j
}
func (s *sessionCapture) public(p Principal) *SessionSelection {
	out := &SessionSelection{Mode: s.mode, TargetID: s.target, IDs: []string{}}
	for _, a := range s.authorities {
		out.IDs = append(out.IDs, a.label)
		if a == p.authority {
			out.ActorSelected = true
		}
	}
	return out
}
func (g *Gateway) captureSessionsLocked(p Principal, d SessionRevokeDraft) (*sessionCapture, identity.Account, error) {
	if len(d.TargetID) != 64 || d.Mode != "one" && d.Mode != "others" || d.Mode == "one" && (len(d.SessionID) != 48 || !hexSessionLabel(d.SessionID)) || d.Mode == "others" && d.SessionID != "" {
		return nil, identity.Account{}, fail("identity_invalid")
	}
	target, e := g.sessionSubjectLocked(p, d.TargetID)
	if e != nil {
		return nil, identity.Account{}, e
	}
	if d.Mode == "others" && (d.TargetID != p.Actor || !g.activeIssuedAuthorityLocked(p.authority)) {
		return nil, identity.Account{}, fail("forbidden")
	}
	out := &sessionCapture{mode: d.Mode, target: d.TargetID}
	for _, a := range g.sessionAuthorities {
		if a.actor != d.TargetID || !g.activeIssuedAuthorityLocked(a) {
			continue
		}
		if d.Mode == "one" && a.label == d.SessionID || d.Mode == "others" && a != p.authority {
			out.authorities = append(out.authorities, a)
		}
	}
	if len(out.authorities) == 0 {
		return nil, identity.Account{}, fail("session_selection_conflict")
	}
	sort.Slice(out.authorities, func(i, j int) bool { return out.authorities[i].label < out.authorities[j].label })
	return out, target, nil
}
func hexSessionLabel(s string) bool {
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}
func (g *Gateway) validateSessionCaptureLocked(p Principal, s *sessionCapture, version uint64) (identity.Book, error) {
	if s == nil || len(s.authorities) == 0 {
		return identity.Book{}, fail("approval_binding")
	}
	d := SessionRevokeDraft{TargetID: s.target, Mode: s.mode}
	if s.mode == "one" {
		d.SessionID = s.authorities[0].label
	}
	fresh, _, e := g.captureSessionsLocked(p, d)
	if e != nil {
		return identity.Book{}, e
	}
	if !slices.Equal(s.authorities, fresh.authorities) {
		return identity.Book{}, fail("session_selection_conflict")
	}
	book, e := g.state.Identity.RecordSessionSelection(p.Actor, s.target, version)
	if e != nil {
		return identity.Book{}, fail(e.Error())
	}
	return book, nil
}
func (g *Gateway) PreviewSelectiveSessions(p Principal, d SessionRevokeDraft, password string) (AccountPlan, error) {
	return g.previewSelectiveSessionsWithReauth(p, d, password, g.ReauthenticateIdentity)
}

// Private deterministic boundary seam; no API/config can replace real reauthentication.
func (g *Gateway) previewSelectiveSessionsWithReauth(p Principal, d SessionRevokeDraft, password string, reauth func(Principal, string) error) (AccountPlan, error) {
	g.mu.Lock()
	selection, before, e := g.captureSessionsLocked(p, d)
	if e != nil {
		g.mu.Unlock()
		return AccountPlan{}, e
	}
	version, config := g.state.Identity.Version(), g.state.Version
	g.mu.Unlock()
	if e = reauth(p, password); e != nil {
		if e.Error() == "password_busy" {
			return AccountPlan{}, e
		}
		return AccountPlan{}, fail("reauth_failed")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e = g.authorizeLocked(p, false); e != nil {
		return AccountPlan{}, e
	}
	if g.state.Version != config {
		return AccountPlan{}, fail("config_conflict")
	}
	if g.state.Identity.Version() != version {
		return AccountPlan{}, fail("identity_conflict")
	}
	candidate, e := g.validateSessionCaptureLocked(p, selection, version)
	if e != nil {
		return AccountPlan{}, e
	}
	operation := selectedSelfSessionsOperation
	if d.TargetID != p.Actor {
		operation = selectedAdminSessionsOperation
	}
	return g.retainAccountApprovalLocked(p, operation, candidate, before, before, version, config, "", []byte{1}, selection)
}
