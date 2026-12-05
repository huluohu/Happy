package server

import (
	"context"
	"errors"
	"happy.local/happy/internal/core"
	"net/http"
	"strconv"
)

type serviceConfigExportFunc func(context.Context, core.Principal, core.ServiceConfigExportRequest) (core.ServiceConfigExport, error)

func (s *Server) serveServiceConfigExport(w http.ResponseWriter, r *http.Request, p core.Principal, export serviceConfigExportFunc) {
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	var req core.ServiceConfigExportRequest
	if !decode(w, r, &req) {
		return
	}
	out, err := export(r.Context(), p, req)
	if err != nil {
		serviceConfigExportError(w, err)
		return
	}
	if r.Context().Err() != nil {
		problem(w, 408, "request_cancelled")
		return
	}
	// Preserve the established server.mu -> gateway.mu lock order. The core
	// renderer never calls into the server under its own lock.
	s.mu.Lock()
	valid := s.accountSessionLocked(r, p)
	s.mu.Unlock()
	if !valid {
		problem(w, 401, "unauthorized")
		return
	}
	if r.Context().Err() != nil {
		problem(w, 408, "request_cancelled")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", out.ContentType)
	w.Header().Set("Content-Disposition", "attachment; filename=\""+out.Filename+"\"")
	w.Header().Set("Content-Length", strconv.Itoa(len(out.Body)))
	w.WriteHeader(200)
	_, _ = w.Write(out.Body)
}

// This endpoint has a deliberately closed error vocabulary. Never leak an
// unexpected underlying message or attach a partial artifact on failure.
func serviceConfigExportError(w http.ResponseWriter, err error) {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		problem(w, 408, "request_cancelled")
		return
	}
	var ce *core.Error
	if errors.As(err, &ce) {
		status := 0
		switch ce.Code {
		case "invalid_input", "service_export_unsupported_kind":
			status = 400
		case "unauthorized":
			status = 401
		case "forbidden":
			status = 403
		case "config_conflict", "identity_conflict":
			status = 409
		case "request_cancelled":
			status = 408
		case "service_export_limit":
			status = 413
		case "service_export_busy":
			status = 429
		case "closed":
			status = 503
		}
		if status != 0 {
			problem(w, status, ce.Code)
			return
		}
	}
	problem(w, 500, "service_export_failed")
}
