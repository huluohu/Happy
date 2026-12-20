package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"sync"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
)

// Runtime device setup is separate from the immutable startup registry.
// Environment-configured 115 always takes precedence, including callbacks.
type official115DeviceSettings struct {
	once sync.Once
	mu   sync.Mutex

	current *cloudstorage.BrowserConnection
	profile core.Official115DeviceProfile
	key     [32]byte
	blocked bool
	audited http.RoundTripper // installed only by the owned integration fixture before serving
}

func (o *official115DeviceSettings) disconnect(owner string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.current != nil {
		o.current.Disconnect(owner)
	}
}

func (s *Server) official115Runtime() *official115DeviceSettings {
	if !s.requireTLS || s.gateway.AuthenticationMode() != "local-account" || s.regionalStorage[cloudstorage.Official115Provider] != nil {
		return nil
	}
	slot := &s.official115Settings
	slot.once.Do(func() {
		slot.mu.Lock()
		defer slot.mu.Unlock()
		slot.key = newStampKey()
		profile, err := s.gateway.ReadOfficial115DeviceProfile()
		if err != nil {
			slot.blocked = true
			return
		}
		if profile == (core.Official115DeviceProfile{}) {
			return
		}
		next, err := cloudstorage.NewOfficial115Device(profile.AppID, profile.Folder, profile.DownloadOrigin, slot.audited)
		if err != nil {
			slot.blocked = true
			return
		}
		slot.current, slot.profile = next, profile
	})
	return slot
}

func (s *Server) regionalProvider(provider string) regionalStorageProvider {
	if p := s.regionalStorage[provider]; p != nil {
		return p
	}
	switch provider {
	case cloudstorage.Official115Provider:
		if slot := s.official115Runtime(); slot != nil {
			slot.mu.Lock()
			defer slot.mu.Unlock()
			if slot.current != nil && !slot.blocked {
				return slot.current
			}
		}
	case cloudstorage.OfficialAlipanProvider:
		if slot := s.officialAlipanRuntime(); slot != nil {
			slot.mu.Lock()
			defer slot.mu.Unlock()
			if slot.current != nil && !slot.blocked {
				return slot.current
			}
		}
	}
	return nil
}

func (o *official115DeviceSettings) revisionLocked(owner string) string {
	h := hmac.New(sha256.New, o.key[:])
	h.Write([]byte("happy:official115-device-settings:v1\x00"))
	h.Write([]byte(owner))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func (s *Server) official115Setup(w http.ResponseWriter, r *http.Request, p core.Principal, action string) {
	w.Header().Set("Cache-Control", "no-store")
	slot := s.official115Runtime()
	if slot == nil {
		problem(w, http.StatusNotFound, "cloud_storage_unavailable")
		return
	}
	slot.mu.Lock()
	defer slot.mu.Unlock()
	if slot.blocked {
		problem(w, http.StatusServiceUnavailable, "official115_setup_unavailable")
		return
	}
	if len(r.Header.Values("Content-Encoding")) != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 {
		problem(w, http.StatusBadRequest, "invalid_input")
		return
	}
	if action == "setup/status" {
		if r.Method != http.MethodGet || r.ContentLength != 0 {
			problem(w, http.StatusMethodNotAllowed, "method")
			return
		}
		write(w, http.StatusOK, struct {
			Editable   bool   `json:"editable"`
			Configured bool   `json:"configured"`
			Revision   string `json:"revision"`
			core.Official115DeviceProfile
		}{true, slot.current != nil, slot.revisionLocked(p.Session), slot.profile})
		return
	}
	if r.Method != http.MethodPost {
		problem(w, http.StatusMethodNotAllowed, "method")
		return
	}
	var in struct {
		Revision       string `json:"revision"`
		AppID          string `json:"appId"`
		Folder         string `json:"folder"`
		DownloadOrigin string `json:"downloadOrigin"`
	}
	if !decodeFrontendTLS(w, r, &in) {
		return
	}
	profile := core.Official115DeviceProfile{AppID: in.AppID, Folder: in.Folder, DownloadOrigin: in.DownloadOrigin}
	if len(in.Revision) != 43 || !hmac.Equal([]byte(in.Revision), []byte(slot.revisionLocked(p.Session))) ||
		r.Context().Err() != nil {
		problem(w, http.StatusPreconditionFailed, "official115_setup_changed")
		return
	}
	next, err := cloudstorage.NewOfficial115Device(in.AppID, in.Folder, in.DownloadOrigin, slot.audited)
	if err != nil || in.Folder == "0" {
		problem(w, http.StatusBadRequest, "invalid_input")
		return
	}
	if slot.current != nil && !slot.current.RetireIdleOfficial115Device() {
		problem(w, http.StatusConflict, "official115_setup_busy")
		return
	}
	if err := s.gateway.SaveOfficial115DeviceProfile(r.Context(), p, slot.profile, profile); err != nil {
		// Do not reopen the old source on a possibly committed new profile.
		slot.current, slot.blocked = nil, true
		problem(w, http.StatusConflict, "official115_setup_unconfirmed")
		return
	}
	slot.current, slot.profile, slot.key = next, profile, newStampKey()
	write(w, http.StatusOK, map[string]bool{"configured": true})
}

func (s *Server) writeOfficial115SetupMarker(w http.ResponseWriter, c regionalStorageProvider, owner string) bool {
	slot := s.official115Runtime()
	if slot == nil {
		return false
	}
	slot.mu.Lock()
	defer slot.mu.Unlock()
	if slot.blocked || (slot.current != nil && c != slot.current) || (slot.current == nil && c != nil) {
		return false
	}
	state := cloudstorage.BrowserStatus{}
	if c != nil {
		state = c.Status(owner)
	}
	write(w, http.StatusOK, struct {
		cloudstorage.BrowserStatus
		Setup bool `json:"official115Setup,omitempty"`
	}{state, !state.Connected && !state.Awaiting})
	return true
}
