package server

import (
	"happy.local/happy/internal/core"
	"net/http"
)

func (s *Server) stun(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	switch r.URL.Path {
	case "/api/stun/probe-preview":
		var v struct {
			Name string `json:"name"`
		}
		if !decode(w, r, &v) {
			return
		}
		plan, e := s.gateway.PreviewSTUNProbe(p, v.Name)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, plan)
	case "/api/stun/probe-execute":
		var v struct {
			PlanID  string `json:"planId"`
			Key     string `json:"key"`
			Confirm bool   `json:"confirm"`
		}
		if !decode(w, r, &v) {
			return
		}
		if !v.Confirm {
			problem(w, 400, "confirmation_required")
			return
		}
		job, e := s.gateway.ExecuteSTUNProbe(p, v.PlanID, v.Key)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, job)
	case "/api/stun/probe-result":
		var v struct {
			JobID string `json:"jobId"`
		}
		if !decode(w, r, &v) {
			return
		}
		job, e := s.gateway.ReadSTUNProbe(p, v.JobID)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, job)
	case "/api/stun/probe-cancel":
		var v struct {
			JobID string `json:"jobId"`
		}
		if !decode(w, r, &v) {
			return
		}
		if e := s.gateway.CancelSTUNProbe(p, v.JobID); e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, map[string]any{"jobId": v.JobID, "cancelRequested": true})
	default:
		problem(w, 404, "not_found")
	}
}
