package server

import (
	"context"
	"net/http"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
)

// Explicit read only. A comparison never recovers historical attribution.
func (s *Server) baiduSavedPairHistory(w http.ResponseWriter, r *http.Request, p core.Principal, provider regionalStorageProvider, compare bool) {
	w.Header().Set("Cache-Control", "no-store")
	c, ok := provider.(*cloudstorage.BrowserConnection)
	if !ok || r.Method != http.MethodPost || len(r.Header.Values("Content-Encoding")) != 0 ||
		len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 {
		problem(w, 400, "invalid_input")
		return
	}
	var in struct {
		Preset string                       `json:"preset"`
		Grant  string                       `json:"grant"`
		File   cloudstorage.BaiduFileDigest `json:"file"`
	}
	if !decodeFrontendTLS(w, r, &in) {
		return
	}
	if in.Preset == "" || len(in.Preset) > 64 || len(in.Grant) != 43 {
		problem(w, 400, "invalid_input")
		return
	}
	timeout := 10 * time.Second
	if compare {
		timeout = 45 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	s.storageScheduleMu.Lock()
	initial := s.storageSchedule
	s.storageScheduleMu.Unlock()
	live := func() bool {
		s.storageScheduleMu.Lock()
		j := s.storageSchedule
		paused := j == initial && !s.storageScheduleClosing && (j == nil || j.provider != baiduPairSchedule || !j.status.Active)
		s.storageScheduleMu.Unlock()
		if !paused {
			return false
		}
		st := c.Status(p.Session)
		return ctx.Err() == nil && st.Directory && st.Connected && st.BaiduScheduleUpload &&
			st.BaiduGrantID == in.Grant && s.runningBuildAuthority(r, p) == http.StatusOK
	}
	refuse := func() { problem(w, http.StatusPreconditionFailed, "baidu_recovery_receipt_unverified") }
	first, err := s.gateway.BaiduRecoveryBinding(ctx, p)
	if err != nil || !first.MatchesPresetID(in.Preset) || !live() {
		refuse()
		return
	}
	if compare {
		// The caller supplied a file digest, not an enrolled volume. Require
		// this exact saved pair on every provider call, even after a remount.
		current := func() bool {
			if !live() {
				return false
			}
			now, err := s.gateway.BaiduRecoveryBinding(ctx, p)
			return err == nil && now == first && live()
		}
		results, err := c.VerifyBaiduFiles(ctx, p.Session, in.Grant, []cloudstorage.BaiduFileDigest{in.File}, current, first.Matches)
		if err != nil || len(results) != 1 {
			refuse()
			return
		}
		s.storagePairPresetMu.Lock()
		defer s.storagePairPresetMu.Unlock()
		if !current() {
			refuse()
			return
		}
		write(w, http.StatusOK, map[string]any{"comparison": results[0], "file": in.File, "preset": in.Preset})
		return
	}
	origin := func(call context.Context, remote, account string, file cloudstorage.BaiduFileDigest) ([32]byte, error) {
		if !first.Matches(remote, account) || !live() {
			return [32]byte{}, cloudstorage.ErrScope
		}
		return s.gateway.BaiduPairFileOrigin(call, p, in.Preset, remote, account, file.Name, file.SHA256, file.Size)
	}
	id, err := c.BaiduPairHistory(ctx, p.Session, in.Grant, in.File, origin, live)
	if err != nil || id == "" {
		refuse()
		return
	}
	s.storagePairPresetMu.Lock()
	defer s.storagePairPresetMu.Unlock()
	last, err := s.gateway.BaiduRecoveryBinding(ctx, p)
	if err != nil || first != last || !live() {
		refuse()
		return
	}
	write(w, http.StatusOK, map[string]any{"storedId": id, "file": in.File, "preset": in.Preset})
}
