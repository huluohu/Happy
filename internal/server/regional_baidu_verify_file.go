package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
)

type regionalBaiduFilesVerifier interface {
	VerifyBaiduFiles(context.Context, string, string, []cloudstorage.BaiduFileDigest, func() bool, func(string, string) bool) ([]string, error)
}

type baiduVerifyFileInput struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
	Grant  string `json:"grant"`
}

func decodeBaiduVerifyFile(w http.ResponseWriter, r *http.Request, pairReceipt bool) (baiduVerifyFileInput, string, bool) {
	var basic baiduVerifyFileInput
	if !pairReceipt {
		ok := decodeFrontendTLS(w, r, &basic)
		return basic, "", ok
	}
	var wire struct {
		Name            string `json:"name"`
		SHA256          string `json:"sha256"`
		Size            int    `json:"size"`
		Grant           string `json:"grant"`
		ReceiptRevision string `json:"receiptRevision"`
	}
	if !decodeFrontendTLS(w, r, &wire) {
		return basic, "", false
	}
	return baiduVerifyFileInput{wire.Name, wire.SHA256, wire.Size, wire.Grant}, wire.ReceiptRevision, true
}

func (s *Server) regionalBaiduVerifyFiles(w http.ResponseWriter, r *http.Request, p core.Principal, c regionalStorageProvider, action string) {
	batch := action == "verify-files"
	var schedule string
	switch action {
	case "verify-pair-receipt":
		schedule = baiduPairSchedule
	case "verify-upload-receipt":
		schedule = baiduUploadSchedule
	}
	verify, ok := c.(regionalBaiduFilesVerifier)
	state := c.Status(p.Session)
	if !ok || !state.Directory || !state.Connected {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	timeout := 45 * time.Second
	var receiptJob *storageScheduleJob
	var files []cloudstorage.BaiduFileDigest
	var grant string
	if batch {
		timeout *= 2
		var in struct {
			Files []cloudstorage.BaiduFileDigest `json:"files"`
			Grant string                         `json:"grant"`
		}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		files, grant = in.Files, in.Grant
	} else {
		in, revision, ok := decodeBaiduVerifyFile(w, r, schedule != "")
		if !ok {
			return
		}
		files = []cloudstorage.BaiduFileDigest{{Name: in.Name, SHA256: in.SHA256, Size: in.Size}}
		grant = in.Grant
		if schedule != "" {
			if len(revision) != 48 {
				problem(w, http.StatusPreconditionFailed, "baidu_recovery_receipt_unverified")
				return
			}
			if len(grant) != 43 || state.BaiduGrantID != grant {
				problem(w, http.StatusPreconditionFailed, "baidu_recovery_grant_unverified")
				return
			}
			job, proof := s.currentBaiduReceipt(schedule, p.Session, state.Folder, sha256.Sum256([]byte(grant)), revision)
			if job == nil || s.checkBaiduReceipt(r.Context(), p, job) != nil {
				problem(w, http.StatusPreconditionFailed, "baidu_recovery_grant_unverified")
				return
			}
			if proof != files[0] {
				problem(w, http.StatusUnprocessableEntity, "baidu_recovery_snapshot_mismatch")
				return
			}
			receiptJob = job
		}
	}
	// Only the legacy single-file contract may omit the grant. Never
	// attach a reviewed batch to a same-path replacement at admission.
	if !batch && grant == "" {
		grant = state.BaiduGrantID
	}
	if len(grant) != 43 || grant != state.BaiduGrantID {
		problem(w, http.StatusPreconditionFailed, "baidu_recovery_grant_unverified")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	jobCurrent := func() bool {
		return receiptJob == nil || s.checkBaiduReceipt(ctx, p, receiptJob) == nil
	}
	binding, err := s.gateway.BaiduRecoveryBinding(ctx, p)
	refuseBinding := func(code string) {
		if status := s.runningBuildAuthority(r, p); status != 200 {
			problem(w, status, "cloud_storage_owner_required")
			return
		}
		problem(w, http.StatusPreconditionFailed, code)
	}
	if err != nil {
		refuseBinding("baidu_recovery_account_unverified")
		return
	}
	var pinned func(string, string) bool
	if binding.Pinned() {
		pinned = binding.Matches
	}
	if receiptJob != nil && receiptJob.baiduPairPresetID == "" {
		// A manual namesake does not inherit this terminal job's proof.
		pinned, err = receiptJob.baiduPairReceiptAccount.Verifier(receiptJob.baiduPairReceiptRevision, state.Folder, pinned)
		if err != nil {
			refuseBinding("baidu_recovery_account_unverified")
			return
		}
	}
	if !jobCurrent() {
		refuseBinding("baidu_recovery_grant_unverified")
		return
	}
	results, err := verify.VerifyBaiduFiles(ctx, p.Session, grant, files, func() bool {
		return s.runningBuildAuthority(r, p) == http.StatusOK && jobCurrent()
	}, pinned)
	if !jobCurrent() {
		refuseBinding("baidu_recovery_grant_unverified")
		return
	}
	if errors.Is(err, cloudstorage.ErrBaiduRecoveryGrant) {
		refuseBinding("baidu_recovery_grant_unverified")
		return
	}
	if errors.Is(err, cloudstorage.ErrBaiduRecoveryAccount) {
		refuseBinding("baidu_recovery_account_unverified")
		return
	}
	if !s.regionalAfterProvider(w, r, p, err) {
		return
	}
	latest, err := s.gateway.BaiduRecoveryBinding(ctx, p)
	if err != nil || latest != binding {
		refuseBinding("baidu_recovery_account_unverified")
		return
	}
	// The read-only provider call released its lease lock before returning.
	// Do not publish a comparison based on a grant that was disconnected
	// or replaced while the handler checked the durable preset again.
	live := c.Status(p.Session)
	if !live.Directory || !live.Connected || live.Folder != state.Folder || live.BaiduGrantID != grant {
		refuseBinding("baidu_recovery_grant_unverified")
		return
	}
	// Status can wait on the provider while another job replaces this
	// receipt under the same grant, or the local owner signs out.
	if !jobCurrent() {
		refuseBinding("baidu_recovery_grant_unverified")
		return
	}
	if status := s.runningBuildAuthority(r, p); status != http.StatusOK {
		problem(w, status, "cloud_storage_owner_required")
		return
	}
	if batch {
		write(w, http.StatusOK, map[string][]string{"results": results})
	} else {
		write(w, http.StatusOK, map[string]string{"result": results[0]})
	}
}

// Call under storageScheduleMu. Only an exact pending original upload is
// eligible, never a successful or canceled round or a filename alone.
func (j *storageScheduleJob) baiduTerminalCheckName() string {
	st := j.status
	if j.provider == baiduPairSchedule {
		return baiduTerminalPairCheckName(st)
	}
	if j.provider != baiduUploadSchedule || st.Active || st.Next != nil ||
		(st.State != "check-remote" && st.State != "check-prior") || j.baiduPairPresetID != "" ||
		st.CheckUploadName == "" || st.CheckUploadName != st.baiduPairProof.Name ||
		st.baiduPairProof.Size < 1 || len(st.baiduPairProof.SHA256) != 64 ||
		j.baiduPairReceiptAccount == (cloudstorage.BaiduPairReceiptAccount{}) {
		return ""
	}
	return st.CheckUploadName
}

// checkBaiduReceipt protects terminal history's read-only action, not
// the historical rows. Saved jobs must still belong to the authoritative
// original preset, even when a replacement kept the same provider and grant.
func (s *Server) checkBaiduReceipt(ctx context.Context, p core.Principal, j *storageScheduleJob) error {
	if ctx.Err() != nil {
		return cloudstorage.ErrBaiduRecoveryGrant
	}
	s.storagePairPresetMu.Lock()
	defer s.storagePairPresetMu.Unlock()
	current := func() bool {
		s.storageScheduleMu.Lock()
		defer s.storageScheduleMu.Unlock()
		return s.storageSchedule == j && j.owner.Session == p.Session && j.baiduTerminalCheckName() != ""
	}
	if !current() {
		return cloudstorage.ErrBaiduRecoveryGrant
	}
	if err := s.gateway.CheckBaiduScheduleLibrary(ctx, p, j.baiduReceiptLibrary); err != nil {
		return err
	}
	if j.baiduPairPresetID != "" {
		binding, err := s.gateway.BaiduRecoveryBinding(ctx, p)
		if err != nil || !binding.MatchesPresetID(j.baiduPairPresetID) {
			return cloudstorage.ErrBaiduRecoveryGrant
		}
	}
	if ctx.Err() != nil || !current() {
		return cloudstorage.ErrBaiduRecoveryGrant
	}
	return nil
}

func (s *Server) currentBaiduReceipt(schedule, session, folder string, grant [32]byte, revision string) (*storageScheduleJob, cloudstorage.BaiduFileDigest) {
	s.storageScheduleMu.Lock()
	defer s.storageScheduleMu.Unlock()
	j := s.storageSchedule
	if j == nil || j.provider != schedule || j.owner.Session != session ||
		folder == "" || j.status.Target != folder || grant == ([32]byte{}) || j.baiduGrantFingerprint != grant ||
		len(revision) != 48 || j.baiduPairReceiptRevision != revision {
		return nil, cloudstorage.BaiduFileDigest{}
	}
	select {
	case <-j.done:
		if j.baiduTerminalCheckName() != "" {
			return j, j.status.baiduPairProof
		}
	default:
	}
	return nil, cloudstorage.BaiduFileDigest{}
}
