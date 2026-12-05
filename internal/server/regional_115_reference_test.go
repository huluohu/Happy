package server

import (
	"net/http"

	"happy.local/happy/internal/cloudstorage"
)

// configure115Reference is linked only by the isolated test harness. There
// is no flag, environment variable, or runtime vendor configuration.
func (s *Server) configure115Reference(api, content, folder string, tr http.RoundTripper, write ...cloudstorage.Reference115OwnedWriter) error {
	if !s.requireTLS || s.gateway.AuthenticationMode() != "local-account" {
		return cloudstorage.ErrInvalid
	}
	ref, err := cloudstorage.NewReference115(api, content, s.origin+cloudstorage.Reference115Callback, folder, tr, write...)
	if err != nil {
		return err
	}
	if s.regionalStorage == nil {
		s.regionalStorage = map[string]regionalStorageProvider{}
	}
	s.regionalStorage[cloudstorage.Reference115Provider] = ref
	return nil
}
