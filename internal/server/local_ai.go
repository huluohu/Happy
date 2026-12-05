package server

import (
	"bytes"
	"context"
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/jsonbound"
	"io"
	"mime"
	"net/http"
	"time"
	"unicode/utf8"
)

func localAIJSON(raw []byte, keys []string, out any) bool {
	allowed := map[string]bool{}
	for _, k := range keys {
		allowed[k] = true
	}
	seen := map[string]bool{}
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return false
	}
	for d.More() {
		tok, e = d.Token()
		if e != nil {
			return false
		}
		k, ok := tok.(string)
		if !ok || !allowed[k] || seen[k] {
			return false
		}
		seen[k] = true
		var v json.RawMessage
		if d.Decode(&v) != nil || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return false
		}
	}
	tok, e = d.Token()
	if e != nil || tok != json.Delim('}') || len(seen) != len(keys) {
		return false
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return false
	}
	return json.Unmarshal(raw, out) == nil
}
func (s *Server) localAI(w http.ResponseWriter, r *http.Request, p core.Principal) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if r.URL.IsAbs() || r.URL.Host != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.URL.Fragment != "" {
		problem(w, 400, "invalid_input")
		return
	}
	if site := r.Header.Values("Sec-Fetch-Site"); len(site) > 1 || (len(site) == 1 && site[0] != "same-origin" && site[0] != "none") {
		problem(w, 403, "forbidden")
		return
	}
	if r.URL.Path == "/api/assistant/local/descriptor" {
		if r.Method != "GET" {
			problem(w, 405, "method")
			return
		}
		if r.ContentLength != 0 {
			problem(w, 400, "invalid_input")
			return
		}
		v, e := s.gateway.LocalAICapability(p)
		if e != nil {
			s.localAIError(w, e)
			return
		}
		write(w, 200, v)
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
	if e != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) > 0 || len(r.Header.Values("Trailer")) > 0 {
		problem(w, 415, "content_type")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(8 * time.Second))
	defer rc.SetReadDeadline(time.Time{})
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 32768))
	if e != nil || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) || len(r.Trailer) > 0 {
		problem(w, 400, "invalid_input")
		return
	}
	defer clear(raw)
	var value any
	status := 200
	switch r.URL.Path {
	case "/api/assistant/local/preview":
		var v core.LocalAIDraft
		if !localAIJSON(raw, []string{"question", "serviceNames"}, &v) || v.ServiceNames == nil {
			problem(w, 400, "invalid_input")
			return
		}
		value, e = s.gateway.PreviewLocalAI(p, v)
	case "/api/assistant/local/execute":
		var v struct {
			PlanID  string `json:"planId"`
			Key     string `json:"key"`
			Confirm bool   `json:"confirm"`
		}
		if !localAIJSON(raw, []string{"planId", "key", "confirm"}, &v) {
			problem(w, 400, "invalid_input")
			return
		}
		value, e = s.gateway.ExecuteLocalAIContext(ctx, p, v.PlanID, v.Key, v.Confirm)
		status = 202
	case "/api/assistant/local/status", "/api/assistant/local/result", "/api/assistant/local/cancel":
		var v struct {
			JobID string `json:"jobId"`
		}
		if !localAIJSON(raw, []string{"jobId"}, &v) || len(v.JobID) == 0 || len(v.JobID) > 128 {
			problem(w, 400, "invalid_input")
			return
		}
		switch r.URL.Path {
		case "/api/assistant/local/status":
			value, e = s.gateway.LocalAIStatus(p, v.JobID)
		case "/api/assistant/local/result":
			value, e = s.gateway.LocalAIResult(p, v.JobID)
		case "/api/assistant/local/cancel":
			value, e = s.gateway.CancelLocalAI(ctx, p, v.JobID)
		}
	case "/api/assistant/local/review-cancel":
		var v struct {
			PlanID string `json:"planId"`
		}
		if !localAIJSON(raw, []string{"planId"}, &v) {
			problem(w, 400, "invalid_input")
			return
		}
		e = s.gateway.CancelLocalAIReview(p, v.PlanID)
		value = map[string]bool{"ok": true}
	default:
		problem(w, 404, "not_found")
		return
	}
	if e != nil {
		s.localAIError(w, e)
		return
	}
	if ctx.Err() != nil {
		problem(w, 408, "localai_request_expired")
		return
	}
	if e = s.gateway.CheckPrincipal(p); e != nil {
		s.localAIError(w, e)
		return
	}
	write(w, status, value)
}
func (s *Server) localAIError(w http.ResponseWriter, e error) {
	code := e.Error()
	switch code {
	case "localai_request_expired":
		problem(w, 408, code)
	case "localai_unavailable":
		problem(w, 503, code)
	case "localai_busy", "localai_capacity", "rate_limited":
		problem(w, 429, code)
	case "localai_result_missing", "plan_missing":
		problem(w, 404, code)
	default:
		s.err(w, e)
	}
}
