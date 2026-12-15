//go:build linux && (happy_managed_stcp_owner || !happy_managed_stcp_helper)

package core

import "time"

// ManagedSTCPLoginAfter verifies a fresh local password login without
// returning the underlying session or reading any other account's data.
func (g *Gateway) ManagedSTCPLoginAfter(p Principal, ended time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !ended.IsZero() && g.mcpOwnerLocked(p) == nil && p.Role == "owner" && !p.Scoped &&
		g.activeIssuedAuthorityLocked(p.authority) && p.authority.source == authoritySourceLocalPassword &&
		p.authority.created.After(ended)
}
