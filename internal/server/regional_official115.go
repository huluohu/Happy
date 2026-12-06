package server

import (
	"context"
	"happy.local/happy/internal/cloudstorage"
	"net/http"
)

// ConfigureRegionalOfficial115 selects the actual published 115 contract.
// It is independent of the Happy-owned 115 test provider and read-only.
func (s *Server) ConfigureRegionalOfficial115(id, secret, folder, downloadOrigin string, tr ...http.RoundTripper) error {
	if !s.requireTLS || s.gateway.AuthenticationMode() != "local-account" {
		return cloudstorage.ErrInvalid
	}
	cb := s.origin + regionalPrefix + cloudstorage.Official115Provider + "/oauth/callback"
	c, err := cloudstorage.NewOfficial115Browser(id, secret, folder, cb, downloadOrigin, tr...)
	if err != nil {
		return err
	}
	s.setRegionalOfficial115(c)
	return nil
}

// ConfigureRegionalOfficial115Device uses 115's documented device flow. The
// management listener remains local-account HTTPS; no inbound vendor callback.
func (s *Server) ConfigureRegionalOfficial115Device(id, folder, downloadOrigin string, tr ...http.RoundTripper) error {
	if !s.requireTLS || s.gateway.AuthenticationMode() != "local-account" {
		return cloudstorage.ErrInvalid
	}
	c, err := cloudstorage.NewOfficial115Device(id, folder, downloadOrigin, tr...)
	if err != nil {
		return err
	}
	s.setRegionalOfficial115(c)
	return nil
}

func (s *Server) setRegionalOfficial115(c *cloudstorage.BrowserConnection) {
	if s.regionalStorage == nil {
		s.regionalStorage = map[string]regionalStorageProvider{}
	}
	s.regionalStorage[cloudstorage.Official115Provider] = c
}

type regionalOfficial115Device interface {
	BeginOfficial115Device(context.Context, string) (cloudstorage.BrowserStart, error)
	PollOfficial115Device(context.Context, string, string) (string, error)
}
