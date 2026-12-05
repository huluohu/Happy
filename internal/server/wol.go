package server

import (
	"happy.local/happy/internal/core"
	"net/http"
	"time"
)

func (s *Server) wol(w http.ResponseWriter, r *http.Request, p core.Principal) {
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer controller.SetReadDeadline(time.Time{})
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		problem(w, 400, "invalid_input")
		return
	}
	if r.URL.Path == "/api/wol/interfaces" {
		if r.Method != "GET" {
			problem(w, 405, "method")
			return
		}
		if r.ContentLength != 0 {
			problem(w, 400, "invalid_input")
			return
		}
		result, e := s.gateway.WOLInterfaces(p)
		if e != nil {
			s.err(w, e)
			return
		}
		writeWOL(w, result)
		return
	}
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	switch r.URL.Path {
	case "/api/wol/send-preview":
		var v struct {
			Name             string `json:"name"`
			AcknowledgmentID string `json:"acknowledgmentId,omitempty"`
		}
		if !decodeWOL(w, r, &v) {
			return
		}
		plan, e := s.gateway.PreviewWOLSend(p, v.Name, v.AcknowledgmentID)
		if e != nil {
			s.err(w, e)
			return
		}
		writeWOL(w, plan)
	case "/api/wol/send-execute":
		var v struct {
			PlanID  string `json:"planId"`
			Key     string `json:"key"`
			Confirm bool   `json:"confirm"`
		}
		if !decodeWOL(w, r, &v) {
			return
		}
		if !v.Confirm {
			problem(w, 400, "confirmation_required")
			return
		}
		job, e := s.gateway.ExecuteWOLSend(p, v.PlanID, v.Key)
		if e != nil {
			s.err(w, e)
			return
		}
		writeWOL(w, job)
	case "/api/wol/send-result":
		var v struct {
			JobID string `json:"jobId"`
		}
		if !decodeWOL(w, r, &v) {
			return
		}
		receipt, e := s.gateway.ReadWOLSend(p, v.JobID)
		if e != nil {
			s.err(w, e)
			return
		}
		writeWOL(w, receipt)
	case "/api/wol/unknown-acknowledge":
		var v struct {
			ReviewID string `json:"reviewId"`
			Confirm  bool   `json:"confirm"`
		}
		if !decodeWOL(w, r, &v) {
			return
		}
		if !v.Confirm {
			problem(w, 400, "confirmation_required")
			return
		}
		ack, e := s.gateway.AcknowledgeWOLUnknown(p, v.ReviewID)
		if e != nil {
			s.err(w, e)
			return
		}
		writeWOL(w, ack)
	case "/api/wol/send-cancel":
		var v struct {
			JobID string `json:"jobId"`
		}
		if !decodeWOL(w, r, &v) {
			return
		}
		result, e := s.gateway.CancelWOLSend(p, v.JobID)
		if e != nil {
			s.err(w, e)
			return
		}
		writeWOL(w, result)
	default:
		problem(w, 404, "not_found")
	}
}
