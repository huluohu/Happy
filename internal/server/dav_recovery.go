package server

import (
	"mime"
	"net/http"
	"strconv"

	"happy.local/happy/internal/core"
)

const davRecoveryPath = davWriteStatusPath + "/recovery"

func (s *Server) serveDAVRecovery(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.webdavManagementPrincipal(r)
	if !ok || principal.Role != "owner" || principal.Scoped {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	b := s.davDelete.Load()
	if b == nil {
		fileServerProblem(w, 404, "dav_source_write_disabled")
		return
	}
	if r.Method != http.MethodPost {
		fileServerProblem(w, 405, "files_method")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		fileServerProblem(w, 400, "dav_source_input")
		return
	}
	var in struct {
		BackupID string `json:"backupId"`
		Download *bool  `json:"download"`
	}
	if !decodeDAVObject(w, r, &in, 512, map[string]bool{"backupId": true, "download": true}) {
		return
	}
	if !core.ValidDAVRecoveryID(in.BackupID) || in.Download == nil {
		fileServerProblem(w, 400, "dav_source_input")
		return
	}
	access, err := s.fileAccess(r)
	if err != nil {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	defer access.Close()
	alive := func() bool { return r.Context().Err() == nil && access.Check() == nil && s.davDelete.Load() == b }
	if !alive() {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	preview, body, err := b.recovery.ReadVerified(in.BackupID)
	defer clear(body)
	if !alive() {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	if err != nil {
		fileServerProblem(w, 404, "dav_source_recovery_unavailable")
		return
	}
	if !*in.Download {
		writer := s.davCreate.Load()
		canRestore := false
		if writer != nil && writer.source == b.source && writer.id == b.id && writer.id == preview.SourceID && s.davFiles.Load() == writer.source {
			_, e := writer.load()
			canRestore = e == nil
		}
		if !alive() {
			fileServerProblem(w, 403, "files_forbidden")
			return
		}
		fileServerJSON(w, 200, struct {
			core.DAVRecoveryPreview
			CanRestore bool `json:"canRestore"`
		}{preview, canRestore})
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": preview.Name}))
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Header().Set("X-Happy-SHA256", preview.SHA256)
	w.WriteHeader(200)
	_, _ = w.Write(body)
}
