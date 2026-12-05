package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/davsource"
)

const davWriteRenamePath = davWriteStatusPath + "/rename"

var errDAVMoveApprovalChanged = errors.New("dav_move_approval_changed")

// ConfigureDAVRename opts into registered-source single-file rename or move.
// The pinned and reviewed origin must enforce both MOVE preconditions.
func (s *Server) ConfigureDAVRename(registry *core.NativeDAVRegistry, dataPath, credentialPath string) error {
	return s.configureDAVWriter(registry, dataPath, credentialPath, &s.davRename)
}

func (s *Server) serveDAVRename(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.webdavManagementPrincipal(r)
	if !ok || principal.Role != "owner" || principal.Scoped {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	b := s.davRename.Load()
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
		SourceID    string          `json:"sourceId"`
		Folder      []string        `json:"folder"`
		Destination json.RawMessage `json:"destinationFolder"`
		From        string          `json:"from"`
		To          string          `json:"to"`
		IfMatch     string          `json:"ifMatch"`
		SHA256      string          `json:"sha256"`
		Confirm     bool            `json:"confirm"`
	}
	var expected [32]byte
	var destination []string
	if !status {
		if !decodeDAVObject(w, r, &in, 8<<10, map[string]bool{"sourceId": true, "folder": true, "destinationFolder": true, "from": true, "to": true, "ifMatch": true, "sha256": true, "confirm": true}) {
			return
		}
		if in.SourceID != b.id {
			fileServerProblem(w, 409, "dav_source_changed")
			return
		}
		digest, err := hex.DecodeString(in.SHA256)
		if !in.Confirm || in.Folder == nil || in.From == "" || in.To == "" ||
			!davsource.StrongETag(in.IfMatch) || len(in.SHA256) != 64 || in.SHA256 != strings.ToLower(in.SHA256) || err != nil {
			fileServerProblem(w, 400, "dav_source_input")
			return
		}
		expected = [32]byte(digest)
		destination = in.Folder
		if len(in.Destination) != 0 {
			destination = nil
			if json.Unmarshal(in.Destination, &destination) != nil || destination == nil {
				fileServerProblem(w, 400, "dav_source_input")
				return
			}
		}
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
	err = davsource.MoveNativeFile(ctx, cfg.endpoint, in.Folder, destination, in.From, in.To, cfg.ca, credential, expected, in.IfMatch, func() error {
		if !alive() {
			return davsource.ErrAccessDenied
		}
		current, err := b.load()
		if err != nil || !credential.Matches(current) {
			return errDAVMoveApprovalChanged
		}
		return nil
	}, cfg.privateLAN, cfg.privateIP)
	if !alive() {
		fileServerProblem(w, 503, "dav_source_write_unconfirmed")
		return
	}
	switch err {
	case nil:
		fileServerJSON(w, 200, struct {
			Renamed bool   `json:"renamed"`
			SHA256  string `json:"sha256"`
		}{true, in.SHA256})
	case errDAVMoveApprovalChanged:
		fileServerProblem(w, 409, "dav_source_changed")
	case davsource.ErrRenameConflict:
		fileServerProblem(w, 409, "dav_source_rename_conflict")
	case davsource.ErrChecksum, davsource.ErrRevisionChanged:
		fileServerProblem(w, 412, "dav_source_revision_changed")
	case davsource.ErrWriteUnconfirmed:
		fileServerProblem(w, 503, "dav_source_write_unconfirmed")
	default:
		davFilesProblem(w, err)
	}
}
