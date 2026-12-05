package core

import "context"

// Caller owns g.mu, and this method returns owning it. Persisted intent/key
// already exist before releasing the lock; duplicate submissions can read that
// running receipt but cannot launch another preflight. Network I/O owns no
// management lock. Every authority/version/lifecycle check is repeated after it.
func (g *Gateway) preflightBackendDNSLocked(p Principal, plan Plan, jobID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), plan.Expires.Sub(g.now()))
	if g.backendDNSPreflights == nil {
		g.backendDNSPreflights = make(map[string]context.CancelFunc)
	}
	g.backendDNSPreflights[plan.ID] = cancel
	g.backendDNSPreflightWorkers.Add(1)
	defer g.backendDNSPreflightWorkers.Done()
	g.mu.Unlock()
	result := preflightTargetContext(ctx, plan.After)
	g.mu.Lock()
	delete(g.backendDNSPreflights, plan.ID)
	cancel()
	if g.closed || g.state.WriteBlocked {
		return fail("outcome_unknown")
	}
	if e := g.authorizeLocked(p, true); e != nil {
		return e
	}
	current, ok := g.plans[plan.ID]
	if !ok {
		return fail("plan_missing")
	}
	if !g.planIdentityMatchesLocked(p, current) || current.Digest != plan.Digest {
		return fail("approval_binding")
	}
	if current.Cancelled {
		return fail("cancelled")
	}
	if !g.now().Before(current.Expires) {
		return fail("approval_expired")
	}
	if plan.Version != g.state.Version {
		return fail("config_conflict")
	}
	found := false
	for _, j := range g.state.Jobs {
		if j.ID == jobID {
			found = j.Status == "running" && j.PlanID == plan.ID && j.Digest == plan.Digest
			break
		}
	}
	if !found {
		return fail("outcome_unknown")
	}
	if e := g.backendDNSPlanActivationLocked(plan, jobID); e != nil {
		return e
	}
	return result
}

// All methods below own g.mu. They stop only pending preflight work; already
// committed runtime services and approved long-lived jobs are not rolled back.
func (g *Gateway) cancelBackendPreflightLocked(id string) {
	if cancel := g.backendDNSPreflights[id]; cancel != nil {
		cancel()
	}
}
func (g *Gateway) cancelAllBackendPreflightsLocked() {
	for _, cancel := range g.backendDNSPreflights {
		cancel()
	}
}
func (g *Gateway) cancelInvalidBackendPreflightsLocked() {
	g.pruneCloudflareDNSLocked()
	g.localAIPruneLocked() // Shared config-version invalidation, including TLS/WAF publications.
	g.cloudAIPruneLocked()
	version := uint64(0)
	if g.state.Identity != nil {
		version = g.state.Identity.Version()
	}
	for id, cancel := range g.backendDNSPreflights {
		p, ok := g.plans[id]
		if !ok || g.closed || g.state.WriteBlocked || p.Cancelled || p.Version != g.state.Version || p.IdentityVersion != version || p.authority != nil && p.authority.retired || !g.now().Before(p.Expires) {
			cancel()
		}
	}
}
