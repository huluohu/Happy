package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/davsource"
)

const davWriteDeletePath = davWriteStatusPath + "/delete"

type davDeleteBinding struct {
	*davMkdirBinding
	recovery *core.NativeDAVRecovery
}

// ConfigureDAVDelete is separate from other write actions. The origin
// must guarantee an atomic conditional DELETE on a regular file.
func (s *Server) ConfigureDAVDelete(registry *core.NativeDAVRegistry, dataPath, credentialPath, recoveryPath string) error {
	store, err := core.OpenNativeDAVRecovery(recoveryPath, dataPath)
	if err != nil {
		return err
	}
	var writer atomic.Pointer[davMkdirBinding]
	if err = s.configureDAVWriter(registry, dataPath, credentialPath, &writer); err != nil {
		return err
	}
	if !s.davDelete.CompareAndSwap(nil, &davDeleteBinding{writer.Load(), store}) {
		return davsource.ErrInput
	}
	return nil
}

func (s *Server) serveDAVDelete(w http.ResponseWriter, r *http.Request) {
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
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		fileServerProblem(w, 400, "dav_source_input")
		return
	}
	status := r.Method == http.MethodGet
	if status && (r.ContentLength != 0 || len(r.TransferEncoding) != 0) || !status && r.Method != http.MethodPost {
		fileServerProblem(w, 405, "files_method")
		return
	}
	access, err := s.fileAccess(r)
	if err != nil {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	defer access.Close()
	cfg := b.source
	if !status {
		select {
		case cfg.slot <- struct{}{}:
			defer func() { <-cfg.slot }()
		default:
			fileServerProblem(w, 429, "files_busy")
			return
		}
	}
	var in struct {
		SourceID string   `json:"sourceId"`
		Folder   []string `json:"folder"`
		Name     string   `json:"name"`
		IfMatch  string   `json:"ifMatch"`
		SHA256   string   `json:"sha256"`
		Confirm  bool     `json:"confirm"`
	}
	var expected [32]byte
	if !status {
		if !decodeDAVObject(w, r, &in, 8<<10, map[string]bool{"sourceId": true, "folder": true, "name": true, "ifMatch": true, "sha256": true, "confirm": true}) {
			return
		}
		if in.SourceID != b.id {
			fileServerProblem(w, 409, "dav_source_changed")
			return
		}
		digest, err := hex.DecodeString(in.SHA256)
		if !in.Confirm || in.Folder == nil || in.Name == "" ||
			!davsource.StrongETag(in.IfMatch) || len(in.SHA256) != 64 || in.SHA256 != strings.ToLower(in.SHA256) || err != nil {
			fileServerProblem(w, 400, "dav_source_input")
			return
		}
		expected = [32]byte(digest)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 13*time.Second)
	defer cancel()
	stopAccess := context.AfterFunc(access.Context(), cancel)
	defer stopAccess()
	stopSource := context.AfterFunc(cfg.ctx, cancel)
	defer stopSource()
	alive := func() bool { return ctx.Err() == nil && s.davFiles.Load() == cfg && access.Check() == nil }
	if !alive() {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	credential, err := b.load()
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
	if status {
		fileServerJSON(w, 200, struct {
			SourceID string `json:"sourceId"`
		}{b.id})
		return
	}

	rows, err := davsource.ListNativeFolderWithETags(ctx, cfg.endpoint, in.Folder, cfg.ca, credential, cfg.privateLAN, cfg.privateIP)
	if err != nil {
		davFilesProblem(w, err)
		return
	}
	isFile := false
	for _, row := range rows {
		if row.Name == in.Name && !row.Directory && row.ETag == in.IfMatch {
			isFile = true
			break
		}
	}
	if !isFile {
		fileServerProblem(w, 412, "dav_source_revision_changed")
		return
	}
	var stage bytes.Buffer
	if err = davsource.FetchNativeFolderIfMatch(ctx, cfg.endpoint, in.Folder, in.Name, cfg.ca, credential, expected, in.IfMatch, &stage, cfg.privateLAN, cfg.privateIP); err != nil {
		clear(stage.Bytes())
		if err == davsource.ErrChecksum {
			err = davsource.ErrRevisionChanged
		}
		davFilesProblem(w, err)
		return
	}
	defer clear(stage.Bytes())
	if !alive() {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	item := core.DAVRecoveryItem{SourceID: b.id, Folder: in.Folder, Name: in.Name, ETag: in.IfMatch}
	backupID, err := b.recovery.Save(item, expected, stage.Bytes())
	if err == core.ErrDAVRecoveryFull {
		fileServerProblem(w, 507, "dav_source_recovery_full")
		return
	}
	if err != nil {
		fileServerProblem(w, 503, "dav_source_recovery_unavailable")
		return
	}
	if !alive() {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	// Re-read the writer after staging; revocation must stop new work.
	current, err := b.load()
	if err != nil || !credential.Matches(current) {
		fileServerProblem(w, 409, "dav_source_changed")
		return
	}
	check := func() error {
		if !alive() {
			return davsource.ErrAccessDenied
		}
		if e := b.recovery.Verify(backupID, item, expected); e != nil {
			return e
		}
		again, e := b.load()
		if e != nil || !credential.Matches(again) {
			return davsource.ErrAccessDenied
		}
		return nil
	}
	err = davsource.DeleteNativeFile(ctx, cfg.endpoint, in.Folder, in.Name, cfg.ca, credential, expected, in.IfMatch, check, cfg.privateLAN, cfg.privateIP)
	if !alive() {
		fileServerProblem(w, 503, "dav_source_write_unconfirmed")
		return
	}
	if err == davsource.ErrWriteUnconfirmed {
		fileServerJSON(w, 503, struct {
			Code     string `json:"code"`
			BackupID string `json:"backupId"`
		}{"dav_source_write_unconfirmed", backupID})
		return
	}
	switch err {
	case nil:
		fileServerJSON(w, 200, struct {
			Deleted  bool   `json:"deleted"`
			SHA256   string `json:"sha256"`
			BackupID string `json:"backupId"`
		}{true, in.SHA256, backupID})
	case davsource.ErrChecksum:
		fileServerProblem(w, 412, "dav_source_revision_changed")
	case core.ErrDAVRecoveryUnavailable:
		fileServerProblem(w, 503, "dav_source_recovery_unavailable")
	default:
		davFilesProblem(w, err)
	}
}
