package server

import (
	"bytes"
	"context"
	"net/http"
	"sync/atomic"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/davsource"
)

const davWriteStatusPath = davFilesListPath + "/write"
const davWriteMkdirPath = davWriteStatusPath + "/mkdir"

type davMkdirBinding struct {
	source                   *davFilesSource
	registry                 *core.NativeDAVRegistry
	id, data, credentialPath string
}

func (b *davMkdirBinding) load() (*davsource.Credentials, error) {
	catalog, _, err := b.registry.Catalog()
	if err != nil || catalog.Active != b.id {
		return nil, davsource.ErrRevisionChanged
	}
	current, ok := catalog.Source(b.id)
	cfg := b.source
	if !ok || current.Collection != cfg.endpoint || current.PrivateIP != cfg.privateIP || current.PrivateLAN != cfg.privateLAN || !bytes.Equal(current.CA, cfg.ca.Raw) {
		return nil, davsource.ErrRevisionChanged
	}
	credential, err := core.LoadNativeDAVSourceCredentials(b.credentialPath, b.data, cfg.endpoint, cfg.ca, cfg.privateLAN, cfg.privateIP)
	if err != nil {
		return nil, davsource.ErrAccessDenied
	}
	return credential, nil
}

// ConfigureDAVMkdir runs before the native HTTPS listener starts. It binds a
// separate owner-private writer to the registered source selected at startup.
func (s *Server) ConfigureDAVMkdir(registry *core.NativeDAVRegistry, dataPath, credentialPath string) error {
	return s.configureDAVWriter(registry, dataPath, credentialPath, &s.davMkdir)
}

func (s *Server) configureDAVWriter(registry *core.NativeDAVRegistry, dataPath, credentialPath string, slot *atomic.Pointer[davMkdirBinding]) error {
	cfg := s.davFiles.Load()
	if !s.requireTLS || registry == nil || cfg == nil || cfg.id == "" || s.davRegistry != nil || dataPath == "" || credentialPath == "" {
		return davsource.ErrInput
	}
	book, _, err := registry.Catalog()
	if err != nil || book.Active != cfg.id {
		return davsource.ErrInput
	}
	b := &davMkdirBinding{source: cfg, registry: registry, id: book.Active, data: dataPath, credentialPath: credentialPath}
	writer, err := b.load()
	if err != nil {
		return err
	}
	if cfg.credentials != nil && cfg.credentials.Matches(writer) {
		return davsource.ErrInput
	}
	if !slot.CompareAndSwap(nil, b) {
		return davsource.ErrInput
	}
	return nil
}

func (s *Server) serveDAVMkdir(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.webdavManagementPrincipal(r)
	if !ok || principal.Role != "owner" || principal.Scoped {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	b := s.davMkdir.Load()
	if b == nil {
		fileServerProblem(w, 404, "dav_source_write_disabled")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		fileServerProblem(w, 400, "dav_source_input")
		return
	}
	status := r.URL.Path == davWriteStatusPath
	if status && (r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) != 0) || !status && r.Method != http.MethodPost {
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
		Confirm  bool     `json:"confirm"`
	}
	if !status {
		if !decodeDAVObject(w, r, &in, 8<<10, map[string]bool{"sourceId": true, "folder": true, "name": true, "confirm": true}) {
			return
		}
		if in.SourceID != b.id {
			fileServerProblem(w, 409, "dav_source_changed")
			return
		}
		if !in.Confirm || in.Folder == nil || in.Name == "" {
			fileServerProblem(w, 400, "dav_source_input")
			return
		}
	}
	ctx, cancel := context.WithCancel(r.Context())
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
	err = davsource.MakeNativeCollection(ctx, cfg.endpoint, in.Folder, in.Name, cfg.ca, credential, cfg.privateLAN, cfg.privateIP)
	if !alive() {
		fileServerProblem(w, 503, "dav_source_write_unconfirmed")
		return
	}
	switch err {
	case nil:
		fileServerJSON(w, 201, struct {
			Created bool `json:"created"`
		}{true})
	case davsource.ErrCollectionRejected:
		fileServerProblem(w, 409, "dav_source_collection_rejected")
	case davsource.ErrWriteUnconfirmed:
		fileServerProblem(w, 503, "dav_source_write_unconfirmed")
	default:
		davFilesProblem(w, err)
	}
}
