package server

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/jsonbound"
	"io"
	"mime"
	"net/http"
	"unicode/utf8"
)

func (s *Server) schedules(w http.ResponseWriter, r *http.Request, p core.Principal) {
	switch r.URL.Path {
	case "/api/schedules/remove-preview", "/api/schedules/remove-execute", "/api/schedules/remove-cancel", "/api/schedules/remove-receipt":
		s.scheduleRemoval(w, r, p)
		return
	}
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
			Version *uint64         `json:"version"`
			Spec    json.RawMessage `json:"spec"`
		}
		if !decode(w, r, &v) {
			return
		}
		if v.Version == nil {
			problem(w, 400, "invalid_input")
			return
		}
		plan, e := s.gateway.PreviewScheduleJSON(p, *v.Version, v.Spec)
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

// Removal is a distinct closed union. It cannot reinterpret save receipts or
// silently treat omitted incarnation identity as an approved legacy instance.
func (s *Server) scheduleRemoval(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if e := s.gateway.CheckScheduleOwner(p); e != nil {
		s.err(w, e)
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		problem(w, 400, "invalid_input")
		return
	}
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	if len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != s.origin {
		problem(w, 403, "origin_denied")
		return
	}
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
		problem(w, 415, "content_type")
		return
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if e != nil || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) || len(r.Trailer) != 0 {
		problem(w, 400, "invalid_input")
		return
	}
	var result any
	switch r.URL.Path {
	case "/api/schedules/remove-preview":
		var v core.ScheduleRemovalRequest
		if !scheduleRemovalJSON(raw, []string{"version", "name", "revision", "instanceId"}, true, &v) {
			problem(w, 400, "invalid_input")
			return
		}
		if v.InstanceID != nil && !scheduleRemovalInstance(*v.InstanceID) {
			problem(w, 400, "invalid_input")
			return
		}
		result, e = s.gateway.PreviewScheduleRemoval(p, v)
	case "/api/schedules/remove-execute":
		var v struct {
			PlanID  string `json:"planId"`
			Key     string `json:"key"`
			Confirm bool   `json:"confirm"`
		}
		if !scheduleRemovalJSON(raw, []string{"planId", "key", "confirm"}, false, &v) {
			problem(w, 400, "invalid_input")
			return
		}
		if !v.Confirm {
			problem(w, 400, "confirmation_required")
			return
		}
		result, e = s.gateway.ExecuteScheduleRemoval(p, v.PlanID, v.Key)
	case "/api/schedules/remove-receipt":
		var v struct {
			PlanID string `json:"planId"`
			Key    string `json:"key"`
		}
		if !scheduleRemovalJSON(raw, []string{"planId", "key"}, false, &v) {
			problem(w, 400, "invalid_input")
			return
		}
		result, e = s.gateway.ScheduleRemovalReceipt(p, v.PlanID, v.Key)
	case "/api/schedules/remove-cancel":
		var v struct {
			PlanID string `json:"planId"`
		}
		if !scheduleRemovalJSON(raw, []string{"planId"}, false, &v) {
			problem(w, 400, "invalid_input")
			return
		}
		e = s.gateway.CancelScheduleRemoval(p, v.PlanID)
		result = map[string]bool{"ok": true}
	}
	if e != nil {
		switch e.Error() {
		case "schedule_missing", "plan_missing":
			problem(w, 404, e.Error())
		case "schedule_not_removable", "schedule_capacity":
			problem(w, 409, e.Error())
		default:
			s.err(w, e)
		}
		return
	}
	write(w, 200, result)
}
func scheduleRemovalInstance(id string) bool {
	if len(id) != 48 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func scheduleRemovalJSON(raw []byte, keys []string, nullableInstance bool, out any) bool {
	allowed := map[string]bool{}
	for _, key := range keys {
		allowed[key] = true
	}
	seen := map[string]bool{}
	d := json.NewDecoder(bytes.NewReader(raw))
	token, e := d.Token()
	if e != nil || token != json.Delim('{') {
		return false
	}
	for d.More() {
		token, e = d.Token()
		if e != nil {
			return false
		}
		key, ok := token.(string)
		if !ok || !allowed[key] || seen[key] {
			return false
		}
		seen[key] = true
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return false
		}
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) && !(nullableInstance && key == "instanceId") {
			return false
		}
	}
	if token, e = d.Token(); e != nil || token != json.Delim('}') || len(seen) != len(keys) {
		return false
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return false
	}
	return json.Unmarshal(raw, out) == nil
}
