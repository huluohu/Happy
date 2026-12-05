package server

import (
	"happy.local/happy/internal/core"
	"net/http"
	"time"
)

// Bounded body parsing runs without holding the management-session mutex.
// Core stage derivation checks the exact live authority before and after hashing.
func (s *Server) businessAuth(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer controller.SetReadDeadline(time.Time{})
	switch r.URL.Path {
	case "/api/http/auth/stage":
		service, users, ok := decodeBusinessAuthStage(w, r)
		if !ok {
			return
		}
		defer clear(users)
		if !s.trackedSessionMatches(r, p) {
			service = ""
			problem(w, 401, "unauthorized")
			return
		}
		stage, e := s.gateway.StageBusinessAuthUsers(r.Context(), p, service, users)
		clear(users)
		service = ""
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, stage)
	case "/api/http/auth/discard":
		var input struct {
			StageID string `json:"stageId"`
		}
		if !decodeFrontendTLS(w, r, &input) {
			return
		}
		if !s.trackedSessionMatches(r, p) {
			problem(w, 401, "unauthorized")
			return
		}
		if e := s.gateway.DiscardBusinessAuthStage(p, input.StageID); e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, map[string]bool{"discarded": true})
	case "/api/http/auth/preview":
		var input struct {
			Spec    core.Spec `json:"spec"`
			StageID string    `json:"stageId"`
		}
		if !decodeFrontendTLS(w, r, &input) {
			return
		}
		if !s.trackedSessionMatches(r, p) {
			problem(w, 401, "unauthorized")
			return
		}
		plan, e := s.gateway.PreviewBusinessAuth(p, input.Spec, input.StageID)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, plan)
	default:
		problem(w, 404, "not_found")
	}
}
