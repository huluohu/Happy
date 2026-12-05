package server

import (
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/iconlibrary"
	"net/http"
	"time"
)

// Parsing and bounded upload reads precede this lease. Session removal follows
// the same server -> gateway lock order, so revocation cannot race the callback.
func (s *Server) iconLease(r *http.Request, operation func(iconlibrary.Access) error) error {
	c, e := r.Cookie(core.ManagementCookieName)
	if e != nil {
		return iconlibrary.ErrForbidden
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.sessions[c.Value]
	if !ok || !time.Now().Before(v.expires) || !s.trackedSessionMatches(r, v.principal) {
		return iconlibrary.ErrForbidden
	}
	return s.gateway.WithIconLibraryAccess(v.principal, operation)
}
