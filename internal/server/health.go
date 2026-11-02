package server

import "net/http"

// Readiness describes management availability only; no account mode, login
// intent, state versions or credentials are returned and no session is issued.
func (s *Server) readiness(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		problem(w, 405, "method")
		return
	}
	if s.gateway == nil || !s.gateway.ManagementReady() {
		write(w, 503, map[string]string{"status": "not_ready"})
		return
	}
	write(w, 200, map[string]string{"status": "ready"})
}
