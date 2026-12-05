package server

import (
	"happy.local/happy/internal/core"
	"io"
	"net/http"
)

type auditExportFunc func(core.Principal, core.AuditQuery, string, core.AuditExportFormat) (core.AuditExport, error)

func (s *Server) serveAuditExport(w http.ResponseWriter, r *http.Request, p core.Principal, export auditExportFunc) {
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	var v struct {
		Query  core.AuditQuery        `json:"query"`
		Locale string                 `json:"locale"`
		Format core.AuditExportFormat `json:"format"`
	}
	if !decode(w, r, &v) {
		return
	}
	artifact, e := export(p, v.Query, v.Locale, v.Format)
	if e != nil {
		s.err(w, e)
		return
	}
	w.Header().Set("Content-Type", artifact.ContentType)
	w.Header().Set("Content-Disposition", "attachment; filename=\""+artifact.Filename+"\"")
	w.WriteHeader(200)
	io.WriteString(w, artifact.Content)
}
