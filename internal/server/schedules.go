package server

import (
	"happy.local/happy/internal/core"
	"net/http"
)

func (s *Server) schedules(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if r.URL.Path == "/api/schedules" {
		if r.Method != "GET" {
			problem(w, 405, "method")
			return
		}
		state, e := s.gateway.ReadSchedules(p)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, state)
		return
	}
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	switch r.URL.Path {
	case "/api/schedules/preview":
		var v struct {
			Version *uint64           `json:"version"`
			Spec    core.ScheduleSpec `json:"spec"`
		}
		if !decode(w, r, &v) {
			return
		}
		if v.Version == nil {
			problem(w, 400, "invalid_input")
			return
		}
		plan, e := s.gateway.PreviewSchedule(p, *v.Version, v.Spec)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, plan)
	case "/api/schedules/execute", "/api/schedules/receipt":
		var v struct {
			PlanID  string `json:"planId"`
			Key     string `json:"key"`
			Confirm bool   `json:"confirm"`
		}
		if !decode(w, r, &v) {
			return
		}
		var receipt core.ScheduleReceipt
		var e error
		if r.URL.Path == "/api/schedules/execute" {
			if !v.Confirm {
				problem(w, 400, "confirmation_required")
				return
			}
			receipt, e = s.gateway.ExecuteSchedule(p, v.PlanID, v.Key)
		} else {
			receipt, e = s.gateway.ScheduleReceipt(p, v.PlanID, v.Key)
		}
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, receipt)
	case "/api/schedules/cancel":
		var v struct {
			PlanID string `json:"planId"`
		}
		if !decode(w, r, &v) {
			return
		}
		if e := s.gateway.CancelSchedule(p, v.PlanID); e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, map[string]bool{"ok": true})
	default:
		problem(w, 404, "not_found")
	}
}
