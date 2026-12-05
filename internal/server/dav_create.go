package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/davsource"
)

const davWriteCreatePath = davWriteStatusPath + "/create"
const davCreateHeader = "X-Happy-DAV-Create"

// ConfigureDAVCreate opts into single-file upload independently from mkdir.
// The selected origin must enforce conditional PUT atomically.
func (s *Server) ConfigureDAVCreate(registry *core.NativeDAVRegistry, dataPath, credentialPath string) error {
	return s.configureDAVWriter(registry, dataPath, credentialPath, &s.davCreate)
}

func (s *Server) serveDAVCreate(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.webdavManagementPrincipal(r)
	if !ok || principal.Role != "owner" || principal.Scoped {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	b := s.davCreate.Load()
	if b == nil {
		fileServerProblem(w, 404, "dav_source_write_disabled")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		fileServerProblem(w, 400, "dav_source_input")
		return
	}
	status := r.Method == http.MethodGet
	if status && (r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Header.Values(davCreateHeader)) != 0) ||
		!status && r.Method != http.MethodPost {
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
	ctx, cancel := context.WithTimeout(r.Context(), 13*time.Second)
	defer cancel()
	stopAccess := context.AfterFunc(access.Context(), cancel)
	defer stopAccess()
	stopSource := context.AfterFunc(cfg.ctx, cancel)
	defer stopSource()
	alive := func() bool { return ctx.Err() == nil && s.davFiles.Load() == cfg && access.Check() == nil }
	load := func() *davsource.Credentials {
		if !alive() {
			fileServerProblem(w, 403, "files_forbidden")
			return nil
		}
		credential, err := b.load()
		switch err {
		case nil:
			return credential
		case davsource.ErrRevisionChanged:
			fileServerProblem(w, 409, "dav_source_changed")
		default:
			davFilesProblem(w, err)
		}
		return nil
	}
	if status {
		if load() == nil {
			return
		}
		if !alive() {
			fileServerProblem(w, 403, "files_forbidden")
			return
		}
		fileServerJSON(w, 200, struct {
			SourceID string `json:"sourceId"`
			MaxBytes int    `json:"maxBytes"`
		}{b.id, davsource.MaxNativeCreateBytes})
		return
	}
	if r.ContentLength > davsource.MaxNativeCreateBytes {
		fileServerProblem(w, 413, "dav_source_size")
		return
	}
	if r.ContentLength < 0 || len(r.TransferEncoding) != 0 {
		fileServerProblem(w, 411, "dav_source_length_required")
		return
	}
	if v := r.Header.Values("Content-Type"); len(v) != 1 || v[0] != "application/octet-stream" || len(r.Header.Values("Content-Encoding")) != 0 {
		fileServerProblem(w, 415, "content_type")
		return
	}
	var in struct {
		SourceID string   `json:"sourceId"`
		Folder   []string `json:"folder"`
		Name     string   `json:"name"`
		SHA256   string   `json:"sha256"`
		Confirm  bool     `json:"confirm"`
	}
	meta := r.Header.Values(davCreateHeader)
	if len(meta) != 1 || len(meta[0]) > 6144 {
		fileServerProblem(w, 400, "dav_source_input")
		return
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(meta[0])
	if err != nil || !utf8.Valid(raw) || !readDAVObject(bytes.NewReader(raw), &in, map[string]bool{"sourceId": true, "folder": true, "name": true, "sha256": true, "confirm": true}) ||
		!in.Confirm || in.Folder == nil || in.Name == "" || len(in.SHA256) != 64 || in.SHA256 != strings.ToLower(in.SHA256) {
		fileServerProblem(w, 400, "dav_source_input")
		return
	}
	digest, err := hex.DecodeString(in.SHA256)
	if err != nil {
		fileServerProblem(w, 400, "dav_source_input")
		return
	}
	if in.SourceID != b.id {
		fileServerProblem(w, 409, "dav_source_changed")
		return
	}
	select {
	case cfg.slot <- struct{}{}:
		defer func() { <-cfg.slot }()
	default:
		fileServerProblem(w, 429, "files_busy")
		return
	}
	if load() == nil {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, davsource.MaxNativeCreateBytes))
	if err != nil || int64(len(body)) != r.ContentLength {
		fileServerProblem(w, 400, "dav_source_input")
		return
	}
	credential := load()
	if credential == nil {
		return
	}
	if !alive() {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	err = davsource.CreateNativeFile(ctx, cfg.endpoint, in.Folder, in.Name, cfg.ca, credential, body, [32]byte(digest), cfg.privateLAN, cfg.privateIP)
	if !alive() {
		fileServerProblem(w, 503, "dav_source_write_unconfirmed")
		return
	}
	switch err {
	case nil:
		fileServerJSON(w, 201, struct {
			Created bool   `json:"created"`
			SHA256  string `json:"sha256"`
		}{true, in.SHA256})
	case davsource.ErrChecksum:
		fileServerProblem(w, 400, "dav_source_checksum")
	case davsource.ErrFileExists:
		fileServerProblem(w, 409, "dav_source_file_exists")
	case davsource.ErrWriteUnconfirmed:
		fileServerProblem(w, 503, "dav_source_write_unconfirmed")
	default:
		davFilesProblem(w, err)
	}
}
