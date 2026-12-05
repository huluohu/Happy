package core

// NativeID identifies a trusted native input snapshot, not an authorization.
// The management server may use it only as an immutable catalog key.
func (i *ACMEInstallation) NativeID() string {
	if !i.live() {
		return ""
	}
	return i.data.input.ID
}

// ACMEInstallationCandidate is a read-only formal-principal gate. Neither a
// browser ID nor possession of a vault reference grants installation authority.
func (g *Gateway) ACMEInstallationCandidate(p Principal, i *ACMEInstallation) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.acmeOwnerLocked(p, false); e != nil {
		return "", e
	}
	if i == nil || i.data == nil {
		return "", fail("acme_unavailable")
	}
	cfg := i.data.input
	if cfg.Binding.Owner != p.Actor || cfg.IdentityEpoch != p.IdentityEpoch {
		return "", fail("forbidden")
	}
	if !i.live() || i.data.installed.Load() {
		return "", fail("acme_unavailable")
	}
	if _, ok := g.acmeSourceLocked(cfg.SourceService); !ok {
		return "", fail("acme_source_invalid")
	}
	return cfg.ID, nil
}
