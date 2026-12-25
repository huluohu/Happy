package server

import (
	"context"
	"encoding/json"
	"errors"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/ftpservice"
	"happy.local/happy/internal/jsonbound"
	"io"
	"mime"
	"net/http"
	"time"
	"unicode/utf8"
)

func ftpError(w http.ResponseWriter, e error) {
	code := e.Error()
	status := 409
	switch code {
	case "forbidden":
		status = 403
	case "unauthorized", "closed":
		status = 401
	case "plan_missing":
		status = 404
	case "capacity", "ftp_busy", "business_auth_capacity", "password_busy":
		status = 429
	case "ftp_invalid", "business_auth_invalid", "invalid_key",
		"password_invalid", "password_blocked",
		"frontend_tls_material_invalid", "frontend_tls_certificate_unavailable":
		status = 400
	case "approval_binding", "approval_expired", "config_conflict", "idempotency_conflict", "ftp_conflict", "ftp_credentials_required", "ftp_tls_required", "ftp_initialization_unknown", "ftp_subject_binding", "business_auth_stage_unavailable":
		status = 409
	case "outcome_unknown", "recovery_required", "password_policy_unavailable":
		status = 503
	default:
		code = "ftp_unavailable"
		status = 503
	}
	if errors.Is(e, ftpservice.ErrPolicy) {
		status = 400
		code = "ftp_invalid"
	}
	dlnaProblem(w, status, code)
}
func (s *Server) ftpManagement(w http.ResponseWriter, r *http.Request) {
	fileResponseHeaders(w)
	select {
	case s.fileControls <- struct{}{}:
		defer func() { <-s.fileControls }()
	default:
		dlnaProblem(w, 429, "ftp_busy")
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
	switch path {
	case "/api/ftp/status", "/api/ftp/stage-credentials", "/api/ftp/stage-tls", "/api/ftp/preview", "/api/ftp/stop-preview", "/api/ftp/execute", "/api/ftp/cancel", "/api/ftp/receipt",
		"/api/ftp/account-state", "/api/ftp/account-preview", "/api/ftp/account-cancel", "/api/ftp/account-suspend":
	default:
		dlnaProblem(w, 404, "not_found")
		return
	}
	if path == "/api/ftp/status" {
		if r.Method != "GET" {
			w.Header().Set("Allow", "GET")
			dlnaProblem(w, 405, "method")
			return
		}
		v, e := s.gateway.FTPStatus(p)
		if e != nil {
			ftpError(w, e)
		} else {
			dlnaJSON(w, 200, v)
		}
		return
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		dlnaProblem(w, 405, "method")
		return
	}
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
		dlnaProblem(w, 415, "content_type")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(5 * time.Second))
	_ = controller.SetWriteDeadline(time.Now().Add(15 * time.Second))
	defer func() { _ = controller.SetReadDeadline(time.Time{}); _ = controller.SetWriteDeadline(time.Time{}) }()
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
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
	case "/api/ftp/account-state", "/api/ftp/account-preview", "/api/ftp/account-cancel", "/api/ftp/account-suspend":
		var cmd core.FTPAccountCommand
		keys := []string{"name", "revision", "recordDigest", "resourceId", "username", "subjectId"}
		if path != "/api/ftp/account-state" {
			keys = append(keys, "runId")
		}
		if path == "/api/ftp/account-cancel" || path == "/api/ftp/account-suspend" {
			keys = append(keys, "reviewId")
		}
		if path == "/api/ftp/account-suspend" {
			keys = append(keys, "confirm")
		}
		if dlnaCommand(raw, keys, keys, &cmd) != nil || (path == "/api/ftp/account-suspend" && !cmd.Confirm) {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		value, e = s.gateway.FTPAccountControl(p, path[len("/api/ftp/"):], cmd)
	case "/api/ftp/stage-credentials":
		var v struct {
			Name  string
			Users []json.RawMessage
		}
		keys := []string{"name", "users"}
		if dlnaCommand(raw, keys, keys, &v) != nil || len(v.Users) < 1 || len(v.Users) > 8 {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		users := make([]core.BusinessAuthUserInput, 0, len(v.Users))
		defer clear(users)
		for _, u := range v.Users {
			var user core.BusinessAuthUserInput
			keys := []string{"username", "password"}
			if dlnaCommand(u, keys, keys, &user) != nil {
				dlnaProblem(w, 400, "invalid_input")
				return
			}
			users = append(users, user)
		}
		value, e = s.gateway.StageFTPBusinessAuth(ctx, p, v.Name, users)
	case "/api/ftp/stage-tls":
		var v struct {
			Name, Certificate, KeyPEM string
			Version                   uint64
		}
		keys := []string{"name", "certificate", "version", "keyPEM"}
		if dlnaCommand(raw, keys, keys, &v) != nil {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		key := []byte(v.KeyPEM)
		defer clear(key)
		value, e = s.gateway.StageFTPTLSMaterial(p, v.Name, v.Certificate, v.Version, key)
	case "/api/ftp/preview":
		var v core.FTPDraft
		if json.Unmarshal(raw, &v) != nil {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		value, e = s.gateway.PreviewFTP(p, v)
	case "/api/ftp/stop-preview":
		var v struct {
			Name    string
			Version uint64
		}
		keys := []string{"name", "version"}
		if dlnaCommand(raw, keys, keys, &v) != nil {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		value, e = s.gateway.PreviewFTPStop(p, v.Name, v.Version)
	case "/api/ftp/execute":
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
		job, e = s.gateway.ExecuteFTP(p, v.PlanID, v.Digest, v.Key)
		value = job
		if e != nil && job.ID != "" && job.Status == "unknown" {
			dlnaJSON(w, 200, job)
			return
		}
	case "/api/ftp/cancel":
		var v struct{ PlanID string }
		if dlnaCommand(raw, []string{"planId"}, []string{"planId"}, &v) != nil {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		e = s.gateway.CancelFTP(p, v.PlanID)
		value = map[string]bool{"cancelled": e == nil}
	case "/api/ftp/receipt":
		var v struct{ PlanID, Digest string }
		keys := []string{"planId", "digest"}
		if dlnaCommand(raw, keys, keys, &v) != nil {
			dlnaProblem(w, 400, "invalid_input")
			return
		}
		value, e = s.gateway.FTPReadReceipt(p, v.PlanID, v.Digest)
	}
	if e != nil {
		ftpError(w, e)
		return
	}
	dlnaJSON(w, 200, value)
}
