package core

// An uncertain reservation must not leave either its old or desired address
// routing the protected prefix into an older, less-specific public rule.
func (g *Gateway) fenceBusinessAuthListenersLocked(previous, next []Spec, requested []Spec) {
	changed := map[string]bool{}
	oldByName := map[string]Spec{}
	newByName := map[string]Spec{}
	for _, s := range previous {
		oldByName[s.Name] = s
	}
	for _, s := range next {
		newByName[s.Name] = s
	}
	for name, old := range oldByName {
		fresh, ok := newByName[name]
		if !ok || digest(old) != digest(fresh) {
			changed[name] = true
		}
	}
	for name, fresh := range newByName {
		old, ok := oldByName[name]
		if !ok || digest(old) != digest(fresh) {
			changed[name] = true
		}
	}
	for _, s := range requested {
		changed[s.Name] = true
	}
	protected := map[string]bool{}
	all := append(append(append([]Spec{}, previous...), next...), requested...)
	for _, f := range g.forwards {
		all = append(all, f.spec)
	}
	for _, s := range all {
		if changed[s.Name] && (s.HTTPAuth != nil || s.Kind == "static") {
			protected[s.Name] = true
		}
	}
	addresses := map[string]bool{}
	for _, s := range all {
		if protected[s.Name] {
			addresses[s.Listen] = true
		}
	}
	for address := range addresses {
		g.stopFrontendListenerLocked(address)
	}
}

// Expiry is not an uncertain global state transition. Only this pending
// approval's old/new binding may be fenced; committed siblings retain grants.
func (g *Gateway) fenceExpiredBusinessApprovalLocked(plan Plan) {
	affected := []Spec{plan.After}
	if plan.Before != nil {
		affected = append(affected, *plan.Before)
	}
	g.fenceBusinessAuthListenersLocked(g.state.Services, g.state.Services, affected)
}

// After desired state has been persisted, g.state no longer contains the prior
// disabled reservation. Carry the approval's exact old binding through terminal
// persistence failure as well as its desired binding.
func (g *Gateway) fencePlan(next diskState, plan Plan) {
	affected := []Spec{plan.After}
	if plan.Before != nil {
		affected = append(affected, *plan.Before)
	}
	g.fence(next, affected...)
}
