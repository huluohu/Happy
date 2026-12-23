package server

import (
	"happy.local/happy/internal/core"
	"net/http"
)

// overview is the overview page's data, already limited to what the asking
// principal may see.
func (s *Server) overview(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if r.Method != "GET" {
		problem(w, 405, "method")
		return
	}
	view, e := s.gateway.Overview(p)
	if e != nil {
		s.err(w, e)
		return
	}
	write(w, 200, view)
}
