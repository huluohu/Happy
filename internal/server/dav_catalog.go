package server

import (
	"crypto/x509"
	"errors"
	"net/http"
	"runtime"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/davsource"
	"happy.local/happy/internal/filebrowser"
)

const davCatalogPath = davRegistryPath + "/catalog"

type davCatalogRow struct {
	ID         string `json:"id"`
	Collection string `json:"collection"`
	CASHA256   string `json:"caSha256"`
	PrivateLAN bool   `json:"privateLan"`
	PrivateIP  string `json:"privateIP,omitempty"`
}

type davCatalogView struct {
	Revision uint64          `json:"revision"`
	Active   string          `json:"active"`
	Sources  []davCatalogRow `json:"sources"`
	Editable bool            `json:"editable"`
}

type davCatalogReview struct {
	ID        string        `json:"id"`
	Operation string        `json:"operation"`
	Source    davCatalogRow `json:"source"`
	Revision  uint64        `json:"revision"`
	Expires   string        `json:"expires"`
}

type davCatalogIntent struct {
	view      davCatalogReview
	digest    [32]byte
	actor     davRegistryIdentity
	expiry    time.Time
	selection core.NativeDAVSelection
}

func davCatalogRoute(path string) bool {
	return path == davCatalogPath || path == davCatalogPath+"/preview" ||
		path == davCatalogPath+"/commit" || path == davCatalogPath+"/cancel"
}

func publicDAVSource(id string, selection core.NativeDAVSelection) davCatalogRow {
	v := davRegistryResult(selection.Collection, selection.CA, selection.PrivateLAN, selection.PrivateIP)
	return davCatalogRow{ID: id, Collection: v.Collection, CASHA256: v.CASHA256, PrivateLAN: v.PrivateLAN, PrivateIP: v.PrivateIP}
}

func publicDAVCatalog(c core.NativeDAVCatalog, editable bool) davCatalogView {
	view := davCatalogView{Active: c.Active, Revision: c.Revision, Editable: editable, Sources: make([]davCatalogRow, 0, len(c.Sources))}
	for _, row := range c.Sources {
		view.Sources = append(view.Sources, publicDAVSource(row.ID, row.Selection))
	}
	return view
}

func (s *Server) currentDAVCatalog() (core.NativeDAVCatalog, [32]byte, bool, error) {
	if s.davRegistryUncertain {
		return core.NativeDAVCatalog{}, [32]byte{}, false, core.ErrNativeDAVCatalogUnconfirmed
	}
	c, digest, err := s.davRegistry.Catalog()
	live := s.davFiles.Load()
	if err != nil || (live == nil && c.Active != "") || (live != nil && c.Active != live.id) {
		s.davRegistryUncertain = true
		s.installDAVFiles(nil)
		return core.NativeDAVCatalog{}, [32]byte{}, false, core.ErrNativeDAVCatalogUnconfirmed
	}
	// Existing per-process Basic credentials are tied to one source. Never
	// silently replay those credentials against a newly selected authority.
	editable := runtime.GOOS == "linux" && live != nil && (live.credentials == nil || s.davCredentialDirectory != nil)
	return c, digest, editable, nil
}

func (s *Server) serveDAVCatalog(w http.ResponseWriter, r *http.Request, a filebrowser.Access) {
	if p, ok := s.webdavManagementPrincipal(r); !ok || p.Role != "owner" || p.Scoped {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	switch r.URL.Path {
	case davCatalogPath:
		if r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			fileServerProblem(w, 405, "files_method")
			return
		}
		s.davRegistryMu.Lock()
		defer s.davRegistryMu.Unlock()
		if r.Context().Err() != nil || a.Check() != nil {
			fileServerProblem(w, 403, "files_forbidden")
			return
		}
		c, _, editable, err := s.currentDAVCatalog()
		if err != nil {
			davCatalogProblem(w, err)
			return
		}
		fileServerJSON(w, 200, publicDAVCatalog(c, editable))
	case davCatalogPath + "/preview":
		if r.Method != http.MethodPost {
			fileServerProblem(w, 405, "files_method")
			return
		}
		s.previewDAVCatalog(w, r, a)
	case davCatalogPath + "/commit", davCatalogPath + "/cancel":
		if r.Method != http.MethodPost {
			fileServerProblem(w, 405, "files_method")
			return
		}
		s.finishDAVCatalog(w, r, a, r.URL.Path == davCatalogPath+"/cancel")
	}
}

func (s *Server) previewDAVCatalog(w http.ResponseWriter, r *http.Request, a filebrowser.Access) {
	var in struct {
		Operation  string `json:"operation"`
		Collection string `json:"collection"`
		CAPEM      string `json:"caPEM"`
		PrivateLAN *bool  `json:"privateLan"`
		PrivateIP  string `json:"privateIP"`
		SourceID   string `json:"sourceId"`
	}
	if !decodeDAVObject(w, r, &in, 48<<10, map[string]bool{"operation": true, "collection": true, "caPEM": true, "privateLan": true, "privateIP": true, "sourceId": true}) {
		return
	}
	s.davRegistryMu.Lock()
	defer s.davRegistryMu.Unlock()
	if r.Context().Err() != nil || a.Check() != nil {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	c, digest, editable, err := s.currentDAVCatalog()
	if err != nil {
		davCatalogProblem(w, err)
		return
	}
	if !editable {
		davCatalogProblem(w, core.ErrNativeDAVCatalogConflict)
		return
	}
	var id string
	var selected core.NativeDAVSelection
	switch in.Operation {
	case "add":
		if in.SourceID != "" || in.Collection == "" || in.CAPEM == "" || in.PrivateLAN == nil {
			fileServerProblem(w, 400, "dav_source_input")
			return
		}
		selected, err = s.davRegistry.PreparePEM(in.Collection, []byte(in.CAPEM), *in.PrivateLAN, in.PrivateIP)
		if err == nil {
			id, err = s.davRegistry.SourceID(selected)
		}
		if err != nil {
			fileServerProblem(w, 400, "dav_source_input")
			return
		}
		for _, row := range c.Sources {
			if row.Selection.Collection == selected.Collection {
				davCatalogProblem(w, core.ErrNativeDAVCatalogConflict)
				return
			}
		}
		if len(c.Sources) >= core.NativeDAVCatalogCapacity {
			davCatalogProblem(w, core.ErrNativeDAVCatalogConflict)
			return
		}
	case "select", "forget":
		if in.SourceID == "" || in.Collection != "" || in.CAPEM != "" || in.PrivateLAN != nil || in.PrivateIP != "" {
			fileServerProblem(w, 400, "dav_source_input")
			return
		}
		id = in.SourceID
		var ok bool
		if selected, ok = c.Source(id); !ok || c.Active == id {
			davCatalogProblem(w, core.ErrNativeDAVCatalogConflict)
			return
		}
	default:
		fileServerProblem(w, 400, "dav_source_input")
		return
	}
	expiry := time.Now().Add(2 * time.Minute)
	view := davCatalogReview{ID: core.NewID(), Operation: in.Operation, Source: publicDAVSource(id, selected), Revision: c.Revision, Expires: expiry.UTC().Format(time.RFC3339Nano)}
	s.davCatalogIntent = &davCatalogIntent{view: view, digest: digest, actor: davAccessIdentity(a), expiry: expiry, selection: selected}
	fileServerJSON(w, 200, view)
}

func (s *Server) finishDAVCatalog(w http.ResponseWriter, r *http.Request, a filebrowser.Access, cancel bool) {
	var in struct {
		ID      string `json:"planId"`
		Confirm *bool  `json:"confirm"`
	}
	fields := map[string]bool{"planId": true, "confirm": !cancel}
	if !decodeDAVObject(w, r, &in, 1024, fields) {
		return
	}
	if in.ID == "" || !cancel && (in.Confirm == nil || !*in.Confirm) {
		fileServerProblem(w, 400, "dav_source_input")
		return
	}
	s.davRegistryMu.Lock()
	defer s.davRegistryMu.Unlock()
	if r.Context().Err() != nil || a.Check() != nil {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	draft := s.davCatalogIntent
	if draft == nil || draft.view.ID != in.ID || draft.actor != davAccessIdentity(a) || !time.Now().Before(draft.expiry) {
		davCatalogProblem(w, core.ErrNativeDAVCatalogChanged)
		return
	}
	s.davCatalogIntent = nil
	if cancel {
		fileServerJSON(w, 200, map[string]bool{"cancelled": true})
		return
	}
	_, digest, editable, err := s.currentDAVCatalog()
	if err != nil {
		davCatalogProblem(w, err)
		return
	}
	if !editable || draft.digest != digest {
		davCatalogProblem(w, core.ErrNativeDAVCatalogChanged)
		return
	}
	var next core.NativeDAVCatalog
	var replace *davFilesSource
	if draft.view.Operation == "select" {
		ca, e := x509.ParseCertificate(draft.selection.CA)
		if e != nil {
			fileServerProblem(w, 400, "dav_source_input")
			return
		}
		var credential *davsource.Credentials
		if s.davCredentialDirectory != nil {
			credential, e = s.davCredentialDirectory.Load(draft.selection)
			if e != nil {
				fileServerProblem(w, 409, "dav_catalog_credentials")
				return
			}
		}
		replace = makeDAVFilesSource(draft.view.Source.ID, draft.selection.Collection, ca, credential, draft.selection.PrivateLAN, draft.selection.PrivateIP)
	}
	err = s.gateway.AdmitNativeDAVSetup(a, func() error {
		if r.Context().Err() != nil {
			return &filebrowser.Error{Code: "files_forbidden"}
		}
		var e error
		switch draft.view.Operation {
		case "add":
			next, e = s.davRegistry.AddSource(draft.digest, draft.selection)
		case "select":
			next, e = s.davRegistry.SelectSource(draft.digest, draft.view.Source.ID)
		case "forget":
			next, e = s.davRegistry.ForgetSource(draft.digest, draft.view.Source.ID)
		default:
			e = core.ErrNativeDAVCatalogConflict
		}
		if e == nil && replace != nil {
			s.installDAVFiles(replace)
		}
		return e
	})
	if err != nil {
		if replace != nil {
			replace.cancel()
		}
		if errors.Is(err, core.ErrNativeDAVCatalogUnconfirmed) {
			s.davRegistryUncertain = true
			s.installDAVFiles(nil)
		}
		davCatalogProblem(w, err)
		return
	}
	fileServerJSON(w, 200, publicDAVCatalog(next, true))
}

func davCatalogProblem(w http.ResponseWriter, err error) {
	var denied *filebrowser.Error
	switch {
	case errors.As(err, &denied):
		fileServerProblem(w, 403, "files_forbidden")
	case errors.Is(err, core.ErrNativeDAVCatalogConflict):
		fileServerProblem(w, 409, "dav_catalog_conflict")
	case errors.Is(err, core.ErrNativeDAVCatalogChanged):
		fileServerProblem(w, 409, "dav_catalog_changed")
	case errors.Is(err, core.ErrNativeDAVCatalogUnconfirmed):
		fileServerProblem(w, 503, "dav_registry_unconfirmed")
	default:
		fileServerProblem(w, 503, "dav_source_registration_write")
	}
}
