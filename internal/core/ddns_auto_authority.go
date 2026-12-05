package core

// autoDNSPasswordOwnerLocked checks only current admission authority. It does
// not issue a persistent grant. Caller holds g.mu; there are no production
// callers until the independent automatic-DNS grant slice is accepted.
func (g *Gateway) autoDNSPasswordOwnerLocked(p Principal) error {
	if g.state.Identity == nil || p.authority == nil {
		return fail("forbidden")
	}
	if err := g.authorizeLocked(p, false); err != nil {
		return err
	}
	if p.Role != "owner" || p.Scoped {
		return fail("forbidden")
	}
	if !g.activeIssuedAuthorityLocked(p.authority) {
		return fail("unauthorized")
	}
	if p.authority.source != authoritySourceLocalPassword {
		return fail("forbidden")
	}
	return nil
}
