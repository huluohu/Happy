package server

import (
	"context"
	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	"net/http"
	"time"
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

func (s *Server) disconnectOfficial115(w http.ResponseWriter, r *http.Request, p core.Principal, c regionalStorageProvider) {
	var in struct {
		ReadRevision string `json:"readRevision"`
		Handle       string `json:"handle"`
	}
	if !decodeFrontendTLS(w, r, &in) {
		return
	}
	if status := s.runningBuildAuthority(r, p); status != 200 {
		problem(w, status, "cloud_storage_owner_required")
		return
	}
	profile, ok := c.(*cloudstorage.BrowserConnection)
	if !ok || r.Context().Err() != nil || !profile.DisconnectOfficial115Reviewed(p.Session, in.ReadRevision, in.Handle) {
		problem(w, http.StatusPreconditionFailed, "official115_review_changed")
		return
	}
	// Admission rejects a canceled source. A replacement grant may already
	// have started another job in the same session; never stop that job.
	if in.ReadRevision != "" {
		s.storageScheduleMu.Lock()
		j := s.storageSchedule
		retire := sameBaiduScheduleOwner(j, p) && j.provider == cloudstorage.Official115Provider && j.status.Official115ReadRevision == in.ReadRevision
		if retire {
			j.cancel()
		}
		s.storageScheduleMu.Unlock()
		if retire {
			wait, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			select {
			case <-j.done:
			case <-wait.Done():
				problem(w, 409, "cloud_storage_busy")
				return
			}
		}
	}
	write(w, 200, map[string]bool{"disconnected": true})
}
