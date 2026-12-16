package server

import (
	"net/http"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
)

// ConfigureRegionalOfficialAlipan is independent of the owned-reference modes
// and never installs an upload, scheduling, or refresh route.
func (s *Server) ConfigureRegionalOfficialAlipan(id, secret, account, drive, folder, downloadOrigin string, tr ...http.RoundTripper) error {
	if !s.requireTLS || s.gateway.AuthenticationMode() != "local-account" {
		return cloudstorage.ErrInvalid
	}
	cb := s.origin + regionalPrefix + cloudstorage.OfficialAlipanProvider + "/oauth/callback"
	c, err := cloudstorage.NewOfficialAlipanBrowser(id, secret, account, drive, folder, cb, downloadOrigin, tr...)
	if err != nil {
		return err
	}
	if s.regionalStorage == nil {
		s.regionalStorage = map[string]regionalStorageProvider{}
	}
	s.regionalStorage[cloudstorage.OfficialAlipanProvider] = c
	return nil
}

// The legacy current-grant GET stays available. A page supplying either
// review header must supply both; it must never fall back to a new grant.
func (s *Server) regionalAlipanList(w http.ResponseWriter, r *http.Request, p core.Principal, provider regionalStorageProvider) {
	w.Header().Set("Cache-Control", "no-store")
	folder := r.Header.Values("X-Happy-Alipan-Folder")
	revision := r.Header.Values("X-Happy-Alipan-Read-Revision")
	if len(folder) == 0 && len(revision) == 0 {
		cat, err := provider.List(r.Context(), p.Session)
		if s.regionalAfterProvider(w, r, p, err) {
			write(w, http.StatusOK, cat)
		}
		return
	}
	if len(folder) != 1 || len(revision) != 1 || folder[0] == "" || revision[0] == "" {
		problem(w, http.StatusBadRequest, "invalid_input")
		return
	}
	c, ok := provider.(*cloudstorage.BrowserConnection)
	if !ok {
		problem(w, http.StatusNotFound, "cloud_storage_unavailable")
		return
	}
	lease, err := c.BindAlipanImport(p.Session, cloudstorage.AlipanImportReview{Folder: folder[0], Revision: revision[0]})
	if err != nil {
		s.regionalAfterProvider(w, r, p, err)
		return
	}
	cat, err := lease.List(r.Context())
	if !s.regionalAfterProvider(w, r, p, err) {
		return
	}
	if !lease.Active() || r.Context().Err() != nil {
		problem(w, http.StatusConflict, "cloud_storage_operation_refused")
		return
	}
	write(w, http.StatusOK, cat)
}
