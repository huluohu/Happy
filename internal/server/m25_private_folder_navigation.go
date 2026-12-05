package server

import (
	"context"
	"net/http"
	"strings"

	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
)

const privateFolderProtocolHeader = "X-Happy-File-Protocol"
const privateFolderNavigationPath = "/api/files/folders"

type privateFolderNavigationRow struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Revision uint64 `json:"revision"`
}
type privateFolderNavigationFile struct {
	privateFolderNavigationRow
	Bytes int64 `json:"bytes"`
}
type privateFolderNavigationView struct {
	Protocol   int                           `json:"protocol"`
	Generation uint64                        `json:"generation"`
	Folder     privateFolderNavigationRow    `json:"folder"`
	Parent     string                        `json:"parent"`
	Files      []privateFolderNavigationFile `json:"files"`
}

// This port must be bound by a trusted caller to one independently approved
// held current native fixture; it is not constructed from requests/sessions.
// It supplies no Store or legacy fallback. No normal router calls this method.
type privateFolderNavigationReader func(context.Context, core.Principal, string) (privateFolderNavigationView, error)

func (s *Server) privateFolderNavigation(w http.ResponseWriter, r *http.Request, read privateFolderNavigationReader) {
	fileResponseHeaders(w)
	deny := func(status int, code string) { fileServerProblem(w, status, code) }
	if r.Host != s.host || len(r.Header.Values("Origin")) > 1 || (r.Header.Get("Origin") != "" && r.Header.Get("Origin") != s.origin) {
		deny(http.StatusForbidden, "files_forbidden")
		return
	}
	select {
	case s.fileControls <- struct{}{}:
		defer func() { <-s.fileControls }()
	default:
		deny(http.StatusTooManyRequests, "files_busy")
		return
	}
	owner, ok := s.filePrincipal(r)
	if !ok || owner.IdentityEpoch == "" || owner.Role != "owner" || owner.Scoped {
		deny(http.StatusForbidden, "files_forbidden")
		return
	}
	protocol := r.Header.Values(privateFolderProtocolHeader)
	if len(protocol) != 1 || protocol[0] != "3" {
		deny(http.StatusConflict, "files_protocol_incompatible")
		return
	}
	if r.Method != http.MethodGet || r.URL.Path != privateFolderNavigationPath || r.URL.RawPath != "" || r.ContentLength != 0 ||
		len(r.TransferEncoding) != 0 {
		deny(http.StatusBadRequest, "files_invalid")
		return
	}
	raw, ok := strings.CutPrefix(r.URL.RawQuery, "parent=")
	if !ok || raw == "root" || !validPrivateFolderID(raw, true) || read == nil {
		deny(http.StatusBadRequest, "files_invalid")
		return
	}
	result, e := read(r.Context(), owner, raw)
	if e != nil || r.Context().Err() != nil || !result.valid(raw) {
		deny(http.StatusServiceUnavailable, "files_storage_unavailable")
		return
	}
	current, ok := s.filePrincipal(r)
	if !ok || current.Actor != owner.Actor || current.Session != owner.Session || current.IdentityEpoch != owner.IdentityEpoch ||
		current.AuthVersion != owner.AuthVersion || current.Role != "owner" || current.Scoped || s.gateway.CheckPrincipal(owner) != nil {
		deny(http.StatusForbidden, "files_forbidden")
		return
	}
	fileServerJSON(w, http.StatusOK, result)
}

func validPrivateFolderID(v string, folder bool) bool {
	if folder && v == "root" {
		return true
	}
	p := "f-"
	if folder {
		p = "d-"
	}
	id, ok := strings.CutPrefix(v, p)
	if !ok || len(id) != 32 {
		return false
	}
	for _, c := range id {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}
func (v privateFolderNavigationView) valid(target string) bool {
	if v.Protocol != 3 || v.Generation == 0 || v.Generation > fb.MaxSafeInteger || v.Folder.ID != target || target == "root" ||
		!validPrivateFolderID(target, true) || fb.ValidateName(v.Folder.Name) != nil || v.Folder.Revision == 0 || v.Folder.Revision > fb.MaxSafeInteger ||
		!validPrivateFolderID(v.Parent, true) || v.Parent == target || v.Files == nil || len(v.Files) > 64 {
		return false
	}
	seen := map[string]bool{}
	for _, r := range v.Files {
		if !validPrivateFolderID(r.ID, false) || seen[r.ID] || fb.ValidateName(r.Name) != nil || r.Revision == 0 || r.Revision > fb.MaxSafeInteger || r.Bytes < 0 || r.Bytes > fb.MaxFileBytes {
			return false
		}
		seen[r.ID] = true
	}
	return true
}
