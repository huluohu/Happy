package server

import (
	"context"
	"happy.local/happy/internal/core"
	"io"
	"net/http"
	"strconv"
)

type auditFullExportFunc func(context.Context, core.Principal, core.AuditFilter, string, core.AuditExportFormat) (core.AuditExport, error)

func (s *Server) serveAuditFullExport(w http.ResponseWriter, r *http.Request, p core.Principal, export auditFullExportFunc) {
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	var v struct {
		Query  core.AuditFilter       `json:"query"`
		Locale string                 `json:"locale"`
		Format core.AuditExportFormat `json:"format"`
	}
	if !decode(w, r, &v) {
		return
	}
	artifact, err := export(r.Context(), p, v.Query, v.Locale, v.Format)
	if err != nil {
		s.err(w, err)
		return
	}
	if r.Context().Err() != nil {
		problem(w, 408, "request_cancelled")
		return
	}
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
	w.Header().Set("Content-Type", artifact.ContentType)
	w.Header().Set("Content-Disposition", "attachment; filename=\""+artifact.Filename+"\"")
	w.Header().Set("Content-Length", strconv.Itoa(len(artifact.Content)))
	w.WriteHeader(200)
	io.WriteString(w, artifact.Content)
}
