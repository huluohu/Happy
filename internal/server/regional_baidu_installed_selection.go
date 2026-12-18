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

// managedBaiduSelection is issued only after the native controller's installed
// source proof. Its revision is an owner-session choice of that already admitted
// app, never a credential, a provider grant or a replacement callback source.
type managedBaiduSelection struct {
	mu  sync.Mutex
	key [32]byte
}

// ConfigureRegionalManagedBaiduReadonly consumes the already verified process
// startup material. Only the explicitly managed native startup calls this
// before serving. HTTP must never construct a profile or mutate this slot.
func (s *Server) ConfigureRegionalManagedBaiduReadonly(profile core.BaiduNativeProfile, audited ...http.RoundTripper) error {
	if s.managedBaidu != nil || s.regionalStorage["baidu"] != nil ||
		profile.UploadJournal != "" || profile.JournalIdentity != "" || profile.JournalFingerprint != "" {
		return cloudstorage.ErrInvalid
	}
	if err := s.ConfigureRegionalBaiduDirectory(profile.ClientID, profile.Secret, profile.Folder, profile.Callback, audited...); err != nil {
		return err
	}
	s.managedBaidu = &managedBaiduSelection{key: newStampKey()}
	return nil
}

func managedBaiduRoute(action string) bool {
	switch action {
	case "status", "setup/status", "directory/begin-reviewed", "directory/finish", "directory/cancel",
		"list", "download", "export", "disconnect":
		return true
	default:
		return false
	}
}

func (m *managedBaiduSelection) revisionLocked(owner string) string {
	mac := hmac.New(sha256.New, m.key[:])
	mac.Write([]byte("happy/installed-baidu-readonly/v1\x00"))
	mac.Write([]byte(owner))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (m *managedBaiduSelection) begin(s *Server, r *http.Request, p core.Principal, c *cloudstorage.BrowserConnection, selected *string) (cloudstorage.BrowserStart, error, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.Context().Err() != nil || selected == nil || len(*selected) != 43 || !hmac.Equal([]byte(*selected), []byte(m.revisionLocked(p.Session))) {
		return cloudstorage.BrowserStart{}, nil, http.StatusPreconditionFailed
	}
	if status := s.runningBuildAuthority(r, p); status != http.StatusOK {
		return cloudstorage.BrowserStart{}, nil, status
	}
	if r.Context().Err() != nil {
		return cloudstorage.BrowserStart{}, nil, http.StatusPreconditionFailed
	}
	start, err := c.Begin(p.Session)
	if err == nil {
		// A new review consumed this choice even if HTTP delivery is lost.
		// The next known unconnected view uses a different selection.
		m.key = newStampKey()
	}
	return start, err, http.StatusOK
}

func writeRegionalBaiduSelectionStatus(w http.ResponseWriter, c regionalStorageProvider, owner string, selected *managedBaiduSelection) {
	if selected == nil {
		write(w, http.StatusOK, c.Status(owner))
		return
	}
	state := struct {
		cloudstorage.BrowserStatus
		Managed  bool   `json:"baiduManagedReadonly"`
		Revision string `json:"baiduInstalledSelection,omitempty"`
	}{Managed: true}
	selected.mu.Lock()
	state.BrowserStatus = c.Status(owner)
	if owner != "" && state.Available && state.Directory && !state.Connected && !state.Awaiting {
		state.Revision = selected.revisionLocked(owner)
	}
	selected.mu.Unlock()
	write(w, http.StatusOK, state)
}
