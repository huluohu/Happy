package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/jsonbound"
	"io"
	"mime"
	"net/http"
	"time"
	"unicode/utf8"
)

const dlnaRequestBytes = 64 << 10

func dlnaJSON(w http.ResponseWriter, status int, value any) {
	raw, e := json.Marshal(value)
	if e != nil || len(raw) > 256<<10 {
		raw = []byte(`{"code":"dlna_unavailable"}`)
		status = 503
	}
	fileResponseHeaders(w)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}
func dlnaProblem(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Connection", "close")
	dlnaJSON(w, status, map[string]string{"code": code})
}
func dlnaError(w http.ResponseWriter, e error) {
	code := e.Error()
	status := 409
	switch code {
	case "forbidden":
		status = 403
	case "unauthorized", "closed":
		status = 401
	case "dlna_invalid", "dlna_resources_invalid", "dlna_listener_invalid", "invalid_key", "network_management_port_reserved", "network_management_network_reserved", "network_management_policy_required":
		status = 400
	case "plan_missing", "files_not_found":
		status = 404
	case "capacity", "dlna_busy", "files_busy":
		status = 429
	case "approval_binding", "approval_expired", "config_conflict", "idempotency_conflict", "dlna_requires_stop", "dlna_device_in_use", "files_conflict", "dlna_folder_changed":
		status = 409
	case "dlna_state_space_low", "dlna_media_space_low":
		status = http.StatusInsufficientStorage
	case "recovery_required", "outcome_unknown", "files_storage_uncertain", "files_storage_unavailable", "dlna_state_space_unavailable", "dlna_media_space_unavailable":
		status = 503
	default:
		code = "dlna_unavailable"
		status = 503
	}
	dlnaProblem(w, status, code)
}
func dlnaCommand(raw []byte, allowed, required []string, out any) error {
	fields := map[string]bool{}
	for _, k := range allowed {
		fields[k] = true
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return errors.New("invalid")
	}
	seen := map[string]bool{}
	for d.More() {
		key, e := d.Token()
		if e != nil {
			return e
		}
		k, ok := key.(string)
		if !ok || seen[k] || !fields[k] {
			return errors.New("invalid")
		}
		seen[k] = true
		var v json.RawMessage
		if d.Decode(&v) != nil || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return errors.New("invalid")
		}
	}
	if tok, e = d.Token(); e != nil || tok != json.Delim('}') {
		return errors.New("invalid")
	}
	for _, k := range required {
		if !seen[k] {
			return errors.New("invalid")
		}
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return errors.New("invalid")
	}
	return json.Unmarshal(raw, out)
}

// Management transport only. Public media remains on its separately approved
// listener and never accepts management cookies as a DLNA client credential.
func (s *Server) serveDLNA(w http.ResponseWriter, r *http.Request) {
	fileResponseHeaders(w)
	select {
	case s.fileControls <- struct{}{}:
		defer func() { <-s.fileControls }()
	default:
		dlnaProblem(w, 429, "dlna_busy")
		return
	}
	if r.Host != s.host {
		dlnaProblem(w, 403, "host_denied")
		return
	}
	if r.URL.RawQuery != "" || r.URL.RawPath != "" {
		dlnaProblem(w, 400, "invalid_input")
		return
	}
	if r.Method != "GET" && (len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != s.origin) {
		dlnaProblem(w, 403, "origin_denied")
		return
	}
	p, ok := s.filePrincipal(r)
	if !ok {
		dlnaProblem(w, 401, "unauthorized")
		return
	}
	path := r.URL.Path
	if path != "/api/dlna/status" && path != "/api/dlna/folder" && path != "/api/dlna/preview" && path != "/api/dlna/stop-preview" && path != "/api/dlna/execute" && path != "/api/dlna/cancel" && path != "/api/dlna/receipt" {
		dlnaProblem(w, 404, "not_found")
		return
	}
	if path == "/api/dlna/status" {
		if r.Method != "GET" {
			w.Header().Set("Allow", "GET")
			dlnaProblem(w, 405, "method")
			return
		}
		value, e := s.gateway.DLNAStatus(p)
		if e != nil {
			dlnaError(w, e)
		} else {
			dlnaJSON(w, 200, value)
		}
		return
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		dlnaProblem(w, 405, "method")
		return
	}
	if r.Header.Get("Range") != "" {
		dlnaProblem(w, 416, "invalid_range")
		return
	}
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
		dlnaProblem(w, 415, "content_type")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(5 * time.Second))
	_ = controller.SetWriteDeadline(time.Now().Add(65 * time.Second))
	defer func() { _ = controller.SetReadDeadline(time.Time{}); _ = controller.SetWriteDeadline(time.Time{}) }()
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, dlnaRequestBytes))
	var limit *http.MaxBytesError
	if errors.As(e, &limit) {
		dlnaProblem(w, 413, "invalid_input")
		return
	}
	if e != nil || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) || len(r.Trailer) != 0 || ctx.Err() != nil {
		dlnaProblem(w, 400, "invalid_input")
		return
	}
	defer clear(raw)
	var value any
	switch path {
	case "/api/dlna/folder":
		if !s.requireTLS || r.TLS == nil {
			dlnaProblem(w, 403, "tls_required")
			return
		}
		var input struct {
			ID string `json:"id"`
		}
		if dlnaCommand(raw, []string{"id"}, []string{"id"}, &input) != nil {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		value, e = s.gateway.DLNAFolder(ctx, p, input.ID)
	case "/api/dlna/preview":
		var draft core.DLNADraft
		if json.Unmarshal(raw, &draft) != nil {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		if (draft.FolderScope != nil || (len(draft.Selections) > 0 && draft.Selections[0].FolderID != "")) && (!s.requireTLS || r.TLS == nil) {
			dlnaProblem(w, 403, "tls_required")
			return
		}
		value, e = s.gateway.PreviewDLNA(ctx, p, draft)
	case "/api/dlna/stop-preview":
		var v struct {
			Name    string `json:"name"`
			Version uint64 `json:"version"`
		}
		keys := []string{"name", "version"}
		if dlnaCommand(raw, keys, keys, &v) != nil {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		value, e = s.gateway.PreviewDLNAStop(p, v.Name, v.Version)
	case "/api/dlna/execute":
		var v struct {
			PlanID, Digest, Key string
			Confirm             bool
		}
		keys := []string{"planId", "digest", "key", "confirm"}
		if dlnaCommand(raw, keys, keys, &v) != nil || !v.Confirm {
			dlnaProblem(w, 400, "confirmation_required")
			return
		}
		var job core.Job
		job, e = s.gateway.ExecuteDLNA(p, v.PlanID, v.Digest, v.Key)
		value = job
		if e != nil && job.ID != "" && job.Status == "unknown" {
			dlnaJSON(w, 200, job)
			return
		}
	case "/api/dlna/cancel":
		var v struct {
			PlanID string `json:"planId"`
		}
		if dlnaCommand(raw, []string{"planId"}, []string{"planId"}, &v) != nil {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		e = s.gateway.CancelDLNA(p, v.PlanID)
		value = map[string]bool{"cancelled": e == nil}
	case "/api/dlna/receipt":
		var v struct{ PlanID, Digest string }
		keys := []string{"planId", "digest"}
		if dlnaCommand(raw, keys, keys, &v) != nil {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		value, e = s.gateway.DLNAReadReceipt(p, v.PlanID, v.Digest)
	}
	if e != nil {
		dlnaError(w, e)
		return
	}
	dlnaJSON(w, 200, value)
}
