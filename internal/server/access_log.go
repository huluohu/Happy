package server

import (
	"happy.local/happy/internal/core"
	"net/http"
)

func (s *Server) accessLog(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if r.URL.Path == "/api/access-log/policy" {
		if r.Method != "GET" {
			problem(w, 405, "method")
			return
		}
		v, e := s.gateway.AccessLogPolicy(p)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, v)
		return
	}
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	switch r.URL.Path {
	case "/api/access-log/query":
		var v core.AccessLogQuery
		if !decode(w, r, &v) {
			return
		}
		page, e := s.gateway.QueryAccessLog(p, v)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, page)
	case "/api/access-log/preview":
		var v struct {
			Version *uint64              `json:"version"`
			Policy  core.AccessLogPolicy `json:"policy"`
		}
		if !decode(w, r, &v) {
			return
		}
		if v.Version == nil {
			problem(w, 400, "invalid_input")
			return
		}
		plan, e := s.gateway.PreviewAccessLog(p, *v.Version, v.Policy)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, plan)
	case "/api/access-log/execute", "/api/access-log/receipt":
		var v struct {
			PlanID  string `json:"planId"`
			Key     string `json:"key"`
			Confirm bool   `json:"confirm"`
		}
		if !decode(w, r, &v) {
			return
		}
		var receipt core.AccessLogReceipt
		var e error
		if r.URL.Path == "/api/access-log/execute" {
			if !v.Confirm {
				problem(w, 400, "confirmation_required")
				return
			}
			receipt, e = s.gateway.ExecuteAccessLog(p, v.PlanID, v.Key)
		} else {
			receipt, e = s.gateway.AccessLogReceipt(p, v.PlanID, v.Key)
		}
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, receipt)
	case "/api/access-log/cancel":
		var v struct {
			PlanID string `json:"planId"`
		}
		if !decode(w, r, &v) {
			return
		}
		if e := s.gateway.CancelAccessLog(p, v.PlanID); e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, map[string]bool{"ok": true})
	default:
		problem(w, 404, "not_found")
	}
}
