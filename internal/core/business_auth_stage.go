package core

import (
	"context"
	"happy.local/happy/internal/identity"
	"time"
)

type BusinessAuthStage struct {
	ID      string    `json:"id"`
	Expires time.Time `json:"expires"`
}
type businessAuthStage struct {
	public                   BusinessAuthStage
	principal                Principal
	service                  string
	users                    []businessAuthCredential
	reusedSecretUsers        map[string]bool
	version, identityVersion uint64
}

func (g *Gateway) businessAuthOwnerLocked(p Principal) error {
	if e := g.authorizeLocked(p, true); e != nil {
		return e
	}
	if g.closed || g.state.WriteBlocked || g.state.Identity == nil || p.Role != "owner" || p.Scoped {
		return fail("business_auth_forbidden")
	}
	return nil
}
func (g *Gateway) pruneBusinessAuthStagesLocked() {
	for id, s := range g.businessAuthStages {
		if !g.now().Before(s.public.Expires) || !g.liveAuthorityLocked(s.principal) || g.state.Identity == nil || s.identityVersion != g.state.Identity.Version() || s.version != g.state.Version {
			delete(g.businessAuthStages, id)
		}
	}
}
func (g *Gateway) StageBusinessAuth(p Principal, service, username, password string) (BusinessAuthStage, error) {
	return g.StageBusinessAuthUsers(context.Background(), p, service, []BusinessAuthUserInput{{Username: username, Password: password}})
}

// Keep singleton fixtures on the same admission and reservation path.
func (g *Gateway) stageBusinessAuth(p Principal, service, username, password string, derive func(*identity.Passwords, string) (identity.Verifier, error)) (BusinessAuthStage, error) {
	return g.stageBusinessAuthUsers(context.Background(), p, service, []BusinessAuthUserInput{{Username: username, Password: password}}, derive)
}
func (g *Gateway) businessAuthStageLocked(p Principal, id, service string) (*businessAuthStage, error) {
	if e := g.businessAuthOwnerLocked(p); e != nil {
		return nil, e
	}
	g.pruneBusinessAuthStagesLocked()
	s := g.businessAuthStages[id]
	if s == nil || s.principal.authority != p.authority || s.principal.Actor != p.Actor || s.principal.Session != p.Session || s.service != service {
		return nil, fail("business_auth_stage_unavailable")
	}
	return s, nil
}
func (g *Gateway) DiscardBusinessAuthStage(p Principal, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.businessAuthOwnerLocked(p); e != nil {
		return e
	}
	s := g.businessAuthStages[id]
	if s == nil {
		return nil
	}
	if s.principal.authority != p.authority || s.principal.Actor != p.Actor || s.principal.Session != p.Session {
		return fail("business_auth_stage_unavailable")
	}
	delete(g.businessAuthStages, id)
	for key, plan := range g.plans {
		if plan.businessAuthStage == id {
			delete(g.plans, key)
		}
	}
	return nil
}
