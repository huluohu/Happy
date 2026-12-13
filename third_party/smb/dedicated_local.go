// SPDX-License-Identifier: BSD-3-Clause

package smb

// NewDedicatedLocalServer opts into one authenticated local account per
// transport for the entire server lifetime. Use separate client connections;
// sharing different accounts on the same socket is not supported in this
// mode. New retains the standard shared transport policy.
func NewDedicatedLocalServer() *Server {
	s := New()
	s.dedicatedLocal = true
	return s
}

// Caller holds Server.mu. A still unauthenticated socket is unowned.
func (c *conn) validDedicatedBinding() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.acceptsLocalTransport() || c.localPrincipal != "" && !validDataAccount(c.localPrincipal) ||
		c.endingUser != "" && c.endingUser != c.localPrincipal {
		return false
	}
	for _, sess := range c.sessions {
		if c.localPrincipal == "" || sess == nil || sess.user != c.localPrincipal {
			return false
		}
	}
	return true
}

func (c *conn) matchesDedicatedOwner(r localRetirement) bool {
	s := c.srv
	s.mu.Lock()
	defer s.mu.Unlock()
	_, original := s.conns[c]
	return original && !s.closed && c.localPrincipal == r.user && validDataAccount(r.user) &&
		c.retirementTickets[r.user] == r.ticket && s.retiredLocal[r.user] == r.ticket.record &&
		c.validDedicatedBinding()
}

// Happy's native listener accepts direct TCP. In particular the optional
// QUIC adapter can return from Close before its connection closes; that is
// not the transport settlement contract of the dedicated mode.
func (c *conn) acceptsLocalTransport() bool {
	return !c.srv.dedicatedLocal || c.transport == "tcp"
}
