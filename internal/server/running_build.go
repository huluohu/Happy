package server

import (
	"happy.local/happy/internal/buildstamp"
	"happy.local/happy/internal/core"
	"net/http"
)

func (s *Server) runningBuild(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if r.Method != http.MethodGet {
		problem(w, http.StatusMethodNotAllowed, "method")
		return
	}
	if origins := r.Header.Values("Origin"); len(origins) != 0 && (len(origins) != 1 || origins[0] != s.origin) {
		problem(w, http.StatusForbidden, "origin_denied")
		return
	}
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		problem(w, http.StatusBadRequest, "invalid_input")
		return
	}
	if len(r.Header.Values("X-Happy-Session")) != 1 || !s.trackedSessionMatches(r, p) {
		problem(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	status := s.runningBuildAuthority(r, p)
	if status != http.StatusOK {
		if status == http.StatusUnauthorized {
			problem(w, status, "unauthorized")
		} else {
			problem(w, status, "forbidden")
		}
		return
	}
	write(w, http.StatusOK, buildstamp.Current())
}

func (s *Server) runningBuildAuthority(r *http.Request, p core.Principal) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.accountSessionLocked(r, p) {
		return http.StatusUnauthorized
	}
	identity, err := s.gateway.CurrentIdentity(p)
	if err != nil {
		return http.StatusUnauthorized
	}
	if identity.Kind != "local-account" || identity.Role != "owner" || identity.Scoped {
		return http.StatusForbidden
	}
	return http.StatusOK
}
