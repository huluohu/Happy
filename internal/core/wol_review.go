package core

import "time"

type wolStage struct {
	principal           Principal
	binding             Plan
	JobID, Service, MAC string
	Frontier            WOLFrontier
	Expires             time.Time
	acknowledgment      bool
}

func (g *Gateway) pruneWOLStagesLocked() {
	for id, s := range g.wolStages {
		if !g.now().Before(s.Expires) || g.wolOwnerLocked(s.principal) != nil {
			delete(g.wolStages, id)
		}
	}
}
func (g *Gateway) wolStageLocked(p Principal, id string, ack bool) (wolStage, error) {
	s, ok := g.wolStages[id]
	if !ok || s.acknowledgment != ack || s.principal.authority != p.authority || s.principal.Actor != p.Actor || s.principal.Session != p.Session {
		return wolStage{}, fail("approval_binding")
	}
	if !auditAccess(p, s.Service) {
		return wolStage{}, fail("forbidden")
	}
	if !g.now().Before(s.Expires) {
		return wolStage{}, fail("wol_ack_expired")
	}
	if !g.planIdentityMatchesLocked(p, s.binding) || s.binding.Version != g.state.Version {
		return wolStage{}, fail("wol_ack_stale")
	}
	f, e := wolFrontier(g.state.Jobs, s.MAC)
	if e != nil {
		return wolStage{}, e
	}
	if f != s.Frontier {
		return wolStage{}, fail("wol_ack_stale")
	}
	return s, nil
}
func (g *Gateway) wolAcknowledgmentLocked(p Principal, id, mac string, f WOLFrontier) (wolStage, error) {
	s, e := g.wolStageLocked(p, id, true)
	if e != nil {
		return s, e
	}
	if s.MAC != mac || s.Frontier != f || f.UnknownCount == 0 {
		return wolStage{}, fail("wol_ack_stale")
	}
	return s, nil
}
func (g *Gateway) ReadWOLSend(p Principal, id string) (WOLReceiptRead, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, false); e != nil {
		return WOLReceiptRead{}, e
	}
	for _, j := range g.state.Jobs {
		if j.ID != id || j.Operation != wolSendOperation {
			continue
		}
		if !auditAccess(p, j.Service) {
			return WOLReceiptRead{}, fail("forbidden")
		}
		public, e := g.publicWOLJob(j)
		if e != nil {
			return WOLReceiptRead{}, e
		}
		out := WOLReceiptRead{Job: public, DeviceState: "unverified"}
		if j.Status != "unknown" || g.wolOwnerLocked(p) != nil {
			return out, nil
		}
		g.pruneWOLStagesLocked()
		count := 0
		for _, s := range g.wolStages {
			if s.principal.authority == p.authority {
				count++
			}
		}
		if count >= 4 || len(g.wolStages) >= 64 {
			return WOLReceiptRead{}, fail("wol_stage_capacity")
		}
		frontier, e := wolFrontier(g.state.Jobs, j.WOL.Review.Target.Config.MAC)
		if e != nil {
			return WOLReceiptRead{}, e
		}
		stage := wolStage{principal: p, binding: Plan{authority: p.authority, Actor: p.Actor, Session: p.Session, IdentityEpoch: p.IdentityEpoch, AuthVersion: p.AuthVersion, IdentityVersion: g.state.Identity.Version(), Version: g.state.Version}, JobID: j.ID, Service: j.Service, MAC: j.WOL.Review.Target.Config.MAC, Frontier: frontier, Expires: g.now().Add(2 * time.Minute).UTC()}
		id := NewID()
		g.wolStages[id] = stage
		out.UnknownReview = &WOLAcknowledgment{ID: id, Expires: stage.Expires}
		return out, nil
	}
	return WOLReceiptRead{}, fail("wol_unavailable")
}
func (g *Gateway) AcknowledgeWOLUnknown(p Principal, id string) (WOLAcknowledgment, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.wolOwnerLocked(p); e != nil {
		return WOLAcknowledgment{}, e
	}
	stage, e := g.wolStageLocked(p, id, false)
	if e != nil {
		return WOLAcknowledgment{}, e
	}
	stage.acknowledgment = true
	nextID := NewID()
	delete(g.wolStages, id)
	g.wolStages[nextID] = stage
	return WOLAcknowledgment{ID: nextID, Expires: stage.Expires}, nil
}
