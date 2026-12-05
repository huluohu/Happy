package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/davsource"
)

const davRestorePath = davRecoveryPath + "/restore"

func (s *Server) serveDAVRestore(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.webdavManagementPrincipal(r)
	if !ok || principal.Role != "owner" || principal.Scoped {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	recovery := s.davDelete.Load()
	writer := s.davCreate.Load()
	if recovery == nil || writer == nil {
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
		BackupID string          `json:"backupId"`
		SourceID string          `json:"sourceId"`
		Digest   string          `json:"sha256"`
		Confirm  bool            `json:"confirm"`
		CopyName json.RawMessage `json:"copyName"`
	}
	if !decodeDAVObject(w, r, &in, 4096, map[string]bool{"backupId": true, "sourceId": true, "sha256": true, "confirm": true, "copyName": true}) {
		return
	}
	if !in.Confirm || !core.ValidDAVRecoveryID(in.BackupID) || !core.ValidDAVRecoveryID(in.Digest) || in.SourceID == "" {
		fileServerProblem(w, 400, "dav_source_input")
		return
	}
	cfg := writer.source
	if in.SourceID != writer.id || recovery.id != writer.id || recovery.source != cfg {
		fileServerProblem(w, 409, "dav_source_changed")
		return
	}
	access, err := s.fileAccess(r)
	if err != nil {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	defer access.Close()
	select {
	case cfg.slot <- struct{}{}:
		defer func() { <-cfg.slot }()
	default:
		fileServerProblem(w, 429, "files_busy")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 13*time.Second)
	defer cancel()
	stopAccess := context.AfterFunc(access.Context(), cancel)
	defer stopAccess()
	stopSource := context.AfterFunc(cfg.ctx, cancel)
	defer stopSource()
	alive := func() bool {
		return ctx.Err() == nil && s.davFiles.Load() == cfg && s.davDelete.Load() == recovery &&
			s.davCreate.Load() == writer && access.Check() == nil
	}
	if !alive() {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	preview, body, err := recovery.recovery.ReadVerified(in.BackupID)
	defer clear(body)
	if !alive() {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	if err != nil {
		fileServerProblem(w, 404, "dav_source_recovery_unavailable")
		return
	}
	if preview.SourceID != writer.id || preview.SHA256 != in.Digest {
		fileServerProblem(w, 409, "dav_source_recovery_changed")
		return
	}
	target, copyName := preview.Name, ""
	if in.CopyName != nil {
		if err := json.Unmarshal(in.CopyName, &copyName); err != nil || !davsource.ValidRecoveryCopyName(copyName, preview.Name) {
			fileServerProblem(w, 400, "dav_source_input")
			return
		}
		target = copyName
	}
	digest, _ := hex.DecodeString(preview.SHA256)
	expected := [32]byte(digest)
	credential, err := writer.load()
	if err == davsource.ErrRevisionChanged {
		fileServerProblem(w, 409, "dav_source_changed")
		return
	}
	if err != nil {
		davFilesProblem(w, err)
		return
	}
	if !alive() {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	checkWriter := func() error {
		if !alive() {
			return davsource.ErrAccessDenied
		}
		next, e := writer.load()
		if e != nil || !credential.Matches(next) {
			return davsource.ErrRevisionChanged
		}
		if !alive() {
			return davsource.ErrAccessDenied
		}
		return nil
	}
	preWrite := func() error {
		if err := recovery.recovery.Verify(in.BackupID, preview.DAVRecoveryItem, expected); err != nil {
			return err
		}
		return checkWriter()
	}
	err = davsource.CreateNativeFileChecked(ctx, cfg.endpoint, preview.Folder, target, cfg.ca, credential, body, expected, preWrite, cfg.privateLAN, cfg.privateIP)
	if !alive() || (err == nil && checkWriter() != nil) {
		fileServerProblem(w, 503, "dav_source_write_unconfirmed")
		return
	}
	switch err {
	case nil:
		fileServerJSON(w, 201, struct {
			Restored bool   `json:"restored"`
			BackupID string `json:"backupId"`
			SHA256   string `json:"sha256"`
			CopyName string `json:"copyName,omitempty"`
		}{true, in.BackupID, in.Digest, copyName})
	case davsource.ErrRevisionChanged:
		fileServerProblem(w, 409, "dav_source_changed")
	case davsource.ErrFileExists:
		fileServerProblem(w, 409, "dav_source_file_exists")
	case core.ErrDAVRecoveryUnavailable:
		fileServerProblem(w, 404, "dav_source_recovery_unavailable")
	case davsource.ErrWriteUnconfirmed:
		fileServerProblem(w, 503, "dav_source_write_unconfirmed")
	default:
		davFilesProblem(w, err)
	}
}
