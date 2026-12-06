package server

import (
	"net/http"

	"happy.local/happy/internal/cloudstorage"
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
