package server

import (
	"context"
	"net/http"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
)

// Called with storageScheduleMu held. The completed worker has discarded
// its source. A prior reservation without this round's binding cannot offer
// an action, even if its visible filename and owner are identical.
func alipanHeldUpload(j *storageScheduleJob, p core.Principal) string {
	if j == nil || j.provider != alipanPairSchedule || p.Session == "" || j.owner.Session != p.Session ||
		j.owner.Actor != p.Actor || j.owner.IdentityEpoch != p.IdentityEpoch || j.owner.AuthVersion != p.AuthVersion ||
		j.owner.Scoped || p.Scoped || p.Role != "owner" || j.owner.Role != p.Role ||
		j.status.Active || j.status.State != "alipan-upload-unknown" || len(j.alipanJobRevision) != 48 ||
		!j.status.alipanProof.Live() {
		return ""
	}
	select {
	case <-j.done:
	default:
		return ""
	}
	var name string
	for _, row := range j.status.PairRows {
		if row.State == "unknown" {
			if name != "" || row.Name == "" || row.Direction != "upload" {
				return ""
			}
			name = row.Name
		}
	}
	return name
}

// The caller has already enforced TLS, tracked owner-only session and the
// isolated reference writer profile. Never accept a caller-selected name,
// path or provider ID. No verification changes the original job or journal.
func (s *Server) checkAlipanScheduledReceipt(w http.ResponseWriter, r *http.Request, p core.Principal) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		problem(w, http.StatusMethodNotAllowed, "method")
		return
	}
	var in struct {
		Revision string `json:"receiptRevision"`
	}
	if !decodeFrontendTLS(w, r, &in) {
		return
	}
	reject := func() { problem(w, http.StatusPreconditionFailed, "alipan_receipt_unconfirmed") }
	connection, ok := s.regionalStorage["alipan-reference"].(*cloudstorage.BrowserConnection)
	if !ok || len(in.Revision) != 48 {
		reject()
		return
	}
	s.storageScheduleMu.Lock()
	job := s.storageSchedule
	name := alipanHeldUpload(job, p)
	if s.storageScheduleClosing || name == "" || job.alipanJobRevision != in.Revision {
		s.storageScheduleMu.Unlock()
		reject()
		return
	}
	proof := job.status.alipanProof
	s.storageScheduleMu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	current := func() bool {
		if ctx.Err() != nil || s.runningBuildAuthority(r, p) != http.StatusOK {
			return false
		}
		s.storageScheduleMu.Lock()
		defer s.storageScheduleMu.Unlock()
		return !s.storageScheduleClosing && s.storageSchedule == job &&
			job.alipanJobRevision == in.Revision && alipanHeldUpload(job, p) == name
	}
	err := connection.VerifyAlipanPairProof(ctx, p.Session, in.Revision, name, proof, current)
	if code := s.runningBuildAuthority(r, p); code != http.StatusOK {
		problem(w, code, "cloud_storage_owner_required")
		return
	}
	if !current() {
		reject()
		return
	}
	state := "unknown"
	if err == nil {
		state = "verified"
	}
	write(w, http.StatusOK, map[string]string{"receiptRevision": in.Revision, "state": state})
}
