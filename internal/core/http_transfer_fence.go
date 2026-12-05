package core

// Affected names come from the desired change, not from listener membership.
func httpTransferFenceChanged(previous, next, requested []Spec) map[string]bool {
	old, fresh := map[string]Spec{}, map[string]Spec{}
	for _, s := range previous {
		old[s.Name] = s
	}
	for _, s := range next {
		fresh[s.Name] = s
	}
	changed := map[string]bool{}
	for name, s := range old {
		n, ok := fresh[name]
		if !ok || digest(s) != digest(n) {
			changed[name] = true
		}
	}
	for name, s := range fresh {
		o, ok := old[name]
		if !ok || digest(s) != digest(o) {
			changed[name] = true
		}
	}
	for _, s := range requested {
		changed[s.Name] = true
	}
	return changed
}

// Preserve actual bindings before auth/static/transfer closure removes shared
// routes and forwards. Adding only already-affected names cannot widen intent.
func (g *Gateway) httpTransferFenceEvidenceLocked(previous, next, requested []Spec) []Spec {
	changed := httpTransferFenceChanged(previous, next, requested)
	out := append([]Spec{}, requested...)
	add := func(s Spec) {
		if changed[s.Name] {
			out = append(out, copySpec(s))
		}
	}
	for _, f := range g.forwards {
		f.mu.Lock()
		add(f.spec)
		f.mu.Unlock()
	}
	for address, h := range g.httpListeners {
		h.mu.RLock()
		routes := append([]httpRoute{}, h.routes...)
		refs := make([]*forward, 0, len(h.refs))
		for f := range h.refs {
			refs = append(refs, f)
		}
		h.mu.RUnlock()
		// The actual owning listener remains evidence even if a desired Spec has
		// already acquired another address. Keep both claims, not just the last one.
		for _, route := range routes {
			add(route.spec)
			s := route.spec
			s.Listen = address
			add(s)
		}
		for _, f := range refs {
			f.mu.Lock()
			s := copySpec(f.spec)
			f.mu.Unlock()
			add(s)
			s.Listen = address
			add(s)
		}
	}
	return out
}

func (g *Gateway) fenceHTTPTransferListenersLocked(previous, next, requested []Spec) {
	requested = g.httpTransferFenceEvidenceLocked(previous, next, requested)
	changed := httpTransferFenceChanged(previous, next, requested)
	all := append(append(append([]Spec{}, previous...), next...), requested...)
	protected := map[string]bool{}
	for _, s := range all {
		if changed[s.Name] && (s.HTTPTransfer != nil || isHTTPText(s)) {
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
