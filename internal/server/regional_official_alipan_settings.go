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
// Environment-configured Alipan always takes precedence, including callbacks.
type officialAlipanDeviceSettings struct {
	once sync.Once
	mu   sync.Mutex

	current *cloudstorage.BrowserConnection
	profile core.OfficialAlipanDeviceProfile
	key     [32]byte
	blocked bool
	audited http.RoundTripper // installed only by the owned integration fixture before serving
}

func (o *officialAlipanDeviceSettings) disconnect(owner string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.current != nil {
		o.current.Disconnect(owner)
	}
}

func (s *Server) officialAlipanRuntime() *officialAlipanDeviceSettings {
	if !s.requireTLS || s.gateway.AuthenticationMode() != "local-account" || s.regionalStorage[cloudstorage.OfficialAlipanProvider] != nil {
		return nil
	}
	slot := &s.officialAlipanSettings
	slot.once.Do(func() {
		slot.mu.Lock()
		defer slot.mu.Unlock()
		slot.key = newStampKey()
		profile, err := s.gateway.ReadOfficialAlipanDeviceProfile()
		if err != nil {
			slot.blocked = true
			return
		}
		if profile == (core.OfficialAlipanDeviceProfile{}) {
			return
		}
		next, err := cloudstorage.NewOfficialAlipanQRBrowser(profile.AppID, profile.Account, profile.Drive, profile.Folder, profile.DownloadOrigin, slot.audited)
		if err != nil {
			slot.blocked = true
			return
		}
		slot.current, slot.profile = next, profile
	})
	return slot
}

func (o *officialAlipanDeviceSettings) revisionLocked(owner string) string {
	h := hmac.New(sha256.New, o.key[:])
	h.Write([]byte("happy:officialAlipan-device-settings:v1\x00"))
	h.Write([]byte(owner))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func (s *Server) officialAlipanSetup(w http.ResponseWriter, r *http.Request, p core.Principal, action string) {
	w.Header().Set("Cache-Control", "no-store")
	slot := s.officialAlipanRuntime()
	if slot == nil {
		problem(w, http.StatusNotFound, "cloud_storage_unavailable")
		return
	}
	slot.mu.Lock()
	defer slot.mu.Unlock()
	if slot.blocked {
		problem(w, http.StatusServiceUnavailable, "alipan_setup_unavailable")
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
			core.OfficialAlipanDeviceProfile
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
		Account        string `json:"account"`
		Drive          string `json:"drive"`
		Folder         string `json:"folder"`
		DownloadOrigin string `json:"downloadOrigin"`
	}
	if !decodeFrontendTLS(w, r, &in) {
		return
	}
	profile := core.OfficialAlipanDeviceProfile{AppID: in.AppID, Account: in.Account, Drive: in.Drive, Folder: in.Folder, DownloadOrigin: in.DownloadOrigin}
	if len(in.Revision) != 43 || !hmac.Equal([]byte(in.Revision), []byte(slot.revisionLocked(p.Session))) ||
		r.Context().Err() != nil {
		problem(w, http.StatusPreconditionFailed, "alipan_setup_changed")
		return
	}
	next, err := cloudstorage.NewOfficialAlipanQRBrowser(in.AppID, in.Account, in.Drive, in.Folder, in.DownloadOrigin, slot.audited)
	if err != nil {
		problem(w, http.StatusBadRequest, "invalid_input")
		return
	}
	if slot.current != nil && !slot.current.RetireIdleOfficialAlipanQR() {
		problem(w, http.StatusConflict, "alipan_setup_busy")
		return
	}
	if err := s.gateway.SaveOfficialAlipanDeviceProfile(r.Context(), p, slot.profile, profile); err != nil {
		// Do not reopen the old source on a possibly committed new profile.
		slot.current, slot.blocked = nil, true
		problem(w, http.StatusConflict, "alipan_setup_unconfirmed")
		return
	}
	slot.current, slot.profile, slot.key = next, profile, newStampKey()
	write(w, http.StatusOK, map[string]bool{"configured": true})
}

func (s *Server) writeOfficialAlipanSetupMarker(w http.ResponseWriter, c regionalStorageProvider, owner string) bool {
	slot := s.officialAlipanRuntime()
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
		Setup bool `json:"officialAlipanSetup,omitempty"`
	}{state, !state.Connected && !state.Awaiting})
	return true
}
