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
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

func (s *Server) rclone(w http.ResponseWriter, r *http.Request) {
	select {
	case s.rcloneControls <- struct{}{}:
		defer func() { <-s.rcloneControls }()
	default:
		problem(w, 429, "rclone_busy")
		return
	}
	if r.URL.IsAbs() || r.URL.Host != "" || r.URL.Opaque != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.URL.Fragment != "" || r.URL.EscapedPath() != r.URL.Path {
		problem(w, 400, "rclone_invalid")
		return
	}
	if r.Method != "GET" && (len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != s.origin) {
		problem(w, 403, "origin_denied")
		return
	}
	if sites := r.Header.Values("Sec-Fetch-Site"); len(sites) > 1 || (len(sites) == 1 && sites[0] != "same-origin" && sites[0] != "none") {
		problem(w, 403, "rclone_forbidden")
		return
	}
	p, ok := s.filePrincipal(r)
	if !ok {
		problem(w, 401, "unauthorized")
		return
	}
	if r.URL.Path == "/api/rclone/capability" {
		if r.Method != "GET" {
			problem(w, 405, "method")
			return
		}
		if r.ContentLength != 0 {
			problem(w, 400, "rclone_invalid")
			return
		}
		v, e := s.gateway.RcloneCapability(p)
		if e != nil {
			rcloneProblem(w, e)
			return
		}
		rcloneJSON(w, v)
		return
	}
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	if len(r.Header.Values("Content-Encoding")) > 0 || len(r.Header.Values("Trailer")) > 0 || len(r.Trailer) > 0 {
		problem(w, 415, "content_type")
		return
	}
	bound := time.Now().Add(8 * time.Second)
	ctx, cancel := context.WithDeadline(r.Context(), bound)
	defer cancel()
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(bound)
	_ = rc.SetWriteDeadline(bound)
	defer rc.SetReadDeadline(time.Time{})
	defer rc.SetWriteDeadline(time.Time{})
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = rc.SetReadDeadline(time.Now())
		if r.Body != nil {
			_ = r.Body.Close()
		}
		close(stopped)
	})
	defer func() {
		if !stop() {
			<-stopped
		}
	}()
	switch r.URL.Path {
	case "/api/rclone/preview":
		var v core.RcloneCopyRequest
		if !decodeRclone(w, r, &v) {
			return
		}
		review, e := s.gateway.PreviewRcloneCopy(ctx, p, v)
		if e != nil {
			rcloneProblem(w, e)
			return
		}
		rcloneJSON(w, review)
	case "/api/rclone/execute":
		var v struct {
			ReviewID string `json:"reviewId"`
			Key      string `json:"key"`
			Confirm  bool   `json:"confirm"`
		}
		if !decodeRclone(w, r, &v) {
			return
		}
		if !v.Confirm {
			problem(w, 400, "confirmation_required")
			return
		}
		j, e := s.gateway.ExecuteRcloneCopy(p, v.ReviewID, v.Key)
		if e != nil {
			rcloneProblem(w, e)
			return
		}
		rcloneJSON(w, j)
	case "/api/rclone/review-cancel":
		var v struct {
			ReviewID string `json:"reviewId"`
		}
		if !decodeRclone(w, r, &v) {
			return
		}
		if e := s.gateway.CancelRcloneReview(p, v.ReviewID); e != nil {
			rcloneProblem(w, e)
			return
		}
		rcloneJSON(w, map[string]bool{"cancelled": true})
	case "/api/rclone/download":
		var v struct {
			JobID string `json:"jobId"`
		}
		if !decodeRclone(w, r, &v) {
			return
		}
		if r.Header.Get("Range") != "" {
			problem(w, 400, "rclone_invalid")
			return
		}
		body, name, e := s.gateway.RcloneResult(ctx, p, v.JobID)
		if e != nil {
			rcloneProblem(w, e)
			return
		}
		defer clear(body)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
		fileResponseHeaders(w)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	case "/api/rclone/receipt", "/api/rclone/progress", "/api/rclone/cancel", "/api/rclone/reconcile":
		var v struct {
			JobID string `json:"jobId"`
		}
		if !decodeRclone(w, r, &v) {
			return
		}
		switch r.URL.Path {
		case "/api/rclone/receipt":
			j, e := s.gateway.RcloneReceipt(p, v.JobID)
			if e != nil {
				rcloneProblem(w, e)
				return
			}
			rcloneJSON(w, j)
		case "/api/rclone/progress":
			j, e := s.gateway.RcloneProgress(p, v.JobID)
			if e != nil {
				rcloneProblem(w, e)
				return
			}
			rcloneJSON(w, j)
		case "/api/rclone/cancel":
			if e := s.gateway.CancelRclone(p, v.JobID); e != nil {
				rcloneProblem(w, e)
				return
			}
			rcloneJSON(w, map[string]bool{"cancelled": true})
		case "/api/rclone/reconcile":
			j, e := s.gateway.ReconcileRclone(ctx, p, v.JobID)
			if e != nil {
				rcloneProblem(w, e)
				return
			}
			rcloneJSON(w, j)
		}
	default:
		problem(w, 404, "not_found")
	}
}

// Exact recursively typed JSON: aliases/duplicates/null/unknown fields cannot
// disappear in encoding/json before the authority-bearing DTO is validated.
func decodeRclone(w http.ResponseWriter, r *http.Request, out any) bool {
	media := r.Header.Values("Content-Type")
	if len(media) != 1 || !fileInitializeMedia.MatchString(media[0]) {
		problem(w, 415, "content_type")
		return false
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if e != nil || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		problem(w, 400, "rclone_invalid")
		return false
	}
	defer clear(raw)
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if !rcloneShape(d, reflect.TypeOf(out).Elem(), 0) {
		problem(w, 400, "rclone_invalid")
		return false
	}
	var trailing any
	if d.Decode(&trailing) != io.EOF || json.Unmarshal(raw, out) != nil {
		problem(w, 400, "rclone_invalid")
		return false
	}
	return true
}
func rcloneShape(d *json.Decoder, t reflect.Type, depth int) bool {
	if depth > 8 {
		return false
	}
	token, e := d.Token()
	if e != nil || token == nil {
		return false
	}
	switch t.Kind() {
	case reflect.Struct:
		if token != json.Delim('{') {
			return false
		}
		fields := map[string]reflect.Type{}
		required := map[string]bool{}
		for i := 0; i < t.NumField(); i++ {
			tag := strings.Split(t.Field(i).Tag.Get("json"), ",")
			fields[tag[0]] = t.Field(i).Type
			required[tag[0]] = len(tag) == 1
		}
		seen := map[string]bool{}
		for d.More() {
			key, e := d.Token()
			name, ok := key.(string)
			field, exists := fields[name]
			if e != nil || !ok || !exists || seen[name] {
				return false
			}
			seen[name] = true
			if !rcloneShape(d, field, depth+1) {
				return false
			}
		}
		end, e := d.Token()
		if e != nil || end != json.Delim('}') {
			return false
		}
		for k, needed := range required {
			if needed && !seen[k] {
				return false
			}
		}
		return true
	case reflect.Slice:
		if token != json.Delim('[') {
			return false
		}
		n := 0
		for d.More() {
			n++
			if n > 16 || !rcloneShape(d, t.Elem(), depth+1) {
				return false
			}
		}
		end, e := d.Token()
		return e == nil && end == json.Delim(']')
	case reflect.String:
		_, ok := token.(string)
		return ok
	case reflect.Bool:
		_, ok := token.(bool)
		return ok
	case reflect.Int64, reflect.Uint64:
		_, ok := token.(json.Number)
		return ok
	}
	return false
}
func rcloneJSON(w http.ResponseWriter, v any) {
	raw, e := json.Marshal(v)
	if e != nil || len(raw) > 16384 {
		problem(w, 503, "rclone_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	_, _ = w.Write(raw)
}
func rcloneProblem(w http.ResponseWriter, e error) {
	code := e.Error()
	status := 503
	switch code {
	case "unauthorized", "closed":
		status = 401
		code = "unauthorized"
	case "forbidden", "rclone_forbidden":
		status = 403
		code = "rclone_forbidden"
	case "rclone_invalid":
		status = 400
	case "rclone_not_found", "rclone_result_unavailable":
		status = 404
	case "approval_binding", "approval_consumed", "idempotency_conflict", "rclone_conflict", "rclone_source_changed", "rclone_source_invalid", "rclone_not_running":
		status = 409
	case "rclone_busy", "capacity", "storage_limit":
		status = 429
		code = "rclone_busy"
	case "rclone_unknown", "rclone_execution_failed", "rclone_preview_failed", "rclone_unavailable", "rclone_component_changed":
	default:
		code = "rclone_unavailable"
	}
	problem(w, status, code)
}
