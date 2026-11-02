package core

// ManagementReady is a non-authorizing, token-free readiness observation. A
// write fence is not ready even before the first account has been initialized.
func (g *Gateway) ManagementReady() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.closed && !g.state.WriteBlocked && !(g.state.Identity == nil && g.identityRequired)
}
