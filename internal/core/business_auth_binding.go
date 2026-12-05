package core

func (g *Gateway) PreviewBusinessAuth(p Principal, s Spec, stageID string) (Plan, error) {
	return g.previewOperationAuth(p, s, nil, nil, "", stageID)
}
func (g *Gateway) businessBindingLiveLocked(b *businessAuthRuntime) bool {
	if b == nil || g.closed || g.state.WriteBlocked || g.state.Identity == nil || b.binding.identityEpoch != g.state.Identity.Epoch() || g.businessAuthRuntimes[b.binding.service] != b {
		return false
	}
	account, e := g.state.Identity.Resolve(b.binding.actor, b.binding.authVersion)
	if e != nil || account.Role != "owner" || account.Scoped {
		return false
	}
	for _, s := range g.state.Services {
		if s.Name == b.binding.service {
			return s.Enabled && s.HTTPAuth != nil && digest(s) == b.binding.policyDigest
		}
	}
	return false
}
func (g *Gateway) refreshBusinessAuthLocked() {
	g.refreshFTPAuthLocked()
	g.pruneBusinessAuthStagesLocked()
	for name, b := range g.businessAuthRuntimes {
		if !g.businessBindingLiveLocked(b) {
			b.close()
			delete(g.businessAuthRuntimes, name)
		}
	}
}
func (g *Gateway) commitBusinessAuthLocked(p Principal, s Spec, stage *businessAuthStage) {
	if old := g.businessAuthRuntimes[s.Name]; old != nil {
		old.close()
		// close has released old.mu. Keep the transaction, but join only the
		// exact generation's hard socket closes, never handlers or watch cleanup.
		if f := g.forwards[s.Name]; f != nil {
			f.revokeBusinessHTTPTransfers(old.ctx)
		}
		delete(g.businessAuthRuntimes, s.Name)
	}
	if !s.Enabled || s.HTTPAuth == nil || stage == nil {
		return
	}
	var b *businessAuthRuntime
	b = newBusinessAuthUsersRuntime(s, stage.users, func() bool { g.mu.Lock(); defer g.mu.Unlock(); return g.businessBindingLiveLocked(b) })
	b.binding.actor = p.Actor
	b.binding.identityEpoch = p.IdentityEpoch
	b.binding.authVersion = p.AuthVersion
	if g.businessAuthRuntimes == nil {
		g.businessAuthRuntimes = map[string]*businessAuthRuntime{}
	}
	g.businessAuthRuntimes[s.Name] = b
	if f := g.forwards[s.Name]; f != nil {
		f.businessAuth.Store(b)
	}
	delete(g.businessAuthStages, stage.public.ID)
}

// Checked after slow persistence as well as before it. A successful terminal
// write does not turn an expired pending approval into an independent grant.
func (g *Gateway) businessAuthExecuteLiveLocked(p Principal, plan Plan, stage *businessAuthStage) error {
	if stage == nil {
		return nil
	}
	if e := g.businessAuthOwnerLocked(p); e != nil {
		return e
	}
	if !g.now().Before(stage.public.Expires) || !g.now().Before(plan.Expires) {
		return fail("approval_expired")
	}
	if plan.BusinessAuthUserCount < 1 || plan.BusinessAuthUserCount > 8 || plan.BusinessAuthUserCount != len(stage.users) || g.businessAuthStages[plan.businessAuthStage] != stage || stage.principal.authority != p.authority || stage.version != plan.Version || stage.identityVersion != g.state.Identity.Version() {
		return fail("approval_binding")
	}
	return g.webdavReaderSecretsLocked(plan.After, stage)
}
