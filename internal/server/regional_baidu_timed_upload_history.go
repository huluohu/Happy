package server

import (
	"context"
	"net/http"
	"regexp"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
)

var baiduTimedOriginalFileID = regexp.MustCompile("^f-[0-9a-f]{32}$")

// Dedicated deliberate check of a local, durable, original timer attempt.
// There is no operation selector that can start a worker or publish bytes.
func (s *Server) verifyBaiduTimedUploadOriginal(w http.ResponseWriter, r *http.Request, p core.Principal, provider regionalStorageProvider) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost || len(r.Header.Values("Content-Encoding")) != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 {
		problem(w, 400, "invalid_input")
		return
	}
	var in struct {
		Grant            string          `json:"grant"`
		Folder           fb.FolderRecord `json:"folder"`
		Item             fb.Item         `json:"item"`
		LocalObservation string          `json:"localObservation"`
	}
	if !decodeFrontendTLS(w, r, &in) {
		return
	}
	refuse := func() { problem(w, 412, "baidu_recovery_receipt_unverified") }
	c, ok := provider.(*cloudstorage.BrowserConnection)
	if !ok || len(in.Grant) != 43 || len(in.LocalObservation) != 64 || !folderIDWire.MatchString(in.Folder.ID) ||
		!baiduTimedOriginalFileID.MatchString(in.Item.ID) || in.Item.Revision == 0 || in.Item.Trashed || in.Item.Bytes < 1 || in.Item.Bytes > 16<<20 {
		refuse()
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	s.storageScheduleMu.Lock()
	original := s.storageSchedule
	s.storageScheduleMu.Unlock()
	live := func() bool {
		s.storageScheduleMu.Lock()
		j := s.storageSchedule
		paused := j == original && !s.storageScheduleClosing && (j == nil || !j.status.Active)
		s.storageScheduleMu.Unlock()
		if !paused || ctx.Err() != nil || s.runningBuildAuthority(r, p) != http.StatusOK {
			return false
		}
		now := c.Status(p.Session)
		return now.Directory && now.Connected && now.BaiduScheduleUpload && now.BaiduGrantID == in.Grant
	}
	if !live() {
		refuse()
		return
	}
	file := cloudstorage.BaiduFileDigest{Name: in.Item.Name, SHA256: in.Item.SHA256, Size: int(in.Item.Bytes)}
	origin := func(call context.Context, remote, account string, selected cloudstorage.BaiduFileDigest) ([32]byte, error) {
		if selected != file || !live() {
			return [32]byte{}, cloudstorage.ErrScope
		}
		return s.gateway.BaiduTimedUploadOrigin(call, p, in.Folder, in.Item, remote, account, in.LocalObservation, nil)
	}
	comparison, err := c.VerifyBaiduTimedAttempt(ctx, p.Session, in.Grant, file, origin, live)
	if err != nil || !live() {
		refuse()
		return
	}
	write(w, 200, map[string]string{"comparison": comparison})
}
