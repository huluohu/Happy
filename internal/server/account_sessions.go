package server

import (
	"happy.local/happy/internal/core"
	"net/http"
	"net/url"
)

func (s *Server) listAccountSessions(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if r.Method != "GET" {
		problem(w, 405, "method")
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		problem(w, 400, "invalid_input")
		return
	}
	if len(q) > 1 || len(q["accountId"]) > 1 || len(q) > 0 && len(q["accountId"]) != 1 {
		problem(w, 400, "invalid_input")
		return
	}
	target := q.Get("accountId")
	if len(q) > 0 && len(target) != 64 {
		problem(w, 400, "invalid_input")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.accountSessionLocked(r, p) {
		problem(w, 401, "unauthorized")
		return
	}
	subject, e := s.gateway.ReadSessionSubject(p, target)
	if e != nil {
		s.err(w, e)
		return
	}
	if s.gateway.CheckPrincipal(p) != nil {
		problem(w, 401, "unauthorized")
		return
	}
	write(w, 200, subject)
}
