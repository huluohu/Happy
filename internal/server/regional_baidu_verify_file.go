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

func (s *Server) regionalBaiduVerifyFiles(w http.ResponseWriter, r *http.Request, p core.Principal, c regionalStorageProvider, batch, pairReceipt bool) {
	verify, ok := c.(regionalBaiduFilesVerifier)
	state := c.Status(p.Session)
	if !ok || !state.Directory || !state.Connected {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	timeout := 45 * time.Second
	var pairJob *storageScheduleJob
	var files []cloudstorage.BaiduFileDigest
	var grant string
	if batch {
		timeout *= 2
		var in struct {
			Files []cloudstorage.BaiduFileDigest `json:"files"`
		}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		files = in.Files
	} else {
		var in struct {
			Name   string `json:"name"`
			SHA256 string `json:"sha256"`
			Size   int    `json:"size"`
			Grant  string `json:"grant"`
		}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		files = []cloudstorage.BaiduFileDigest{{Name: in.Name, SHA256: in.SHA256, Size: in.Size}}
		grant = in.Grant
		if pairReceipt {
			if len(grant) != 43 || state.BaiduGrantID != grant {
				problem(w, http.StatusPreconditionFailed, "baidu_recovery_grant_unverified")
				return
			}
			job, proof := s.currentBaiduPairReceipt(p.Session, state.Folder, sha256.Sum256([]byte(grant)))
			if job == nil || !s.baiduPairReceiptStillCurrent(r.Context(), p, job) {
				problem(w, http.StatusPreconditionFailed, "baidu_recovery_grant_unverified")
				return
			}
			if proof != files[0] {
				problem(w, http.StatusUnprocessableEntity, "baidu_recovery_snapshot_mismatch")
				return
			}
			pairJob = job
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	jobCurrent := func() bool {
		return pairJob == nil || s.baiduPairReceiptStillCurrent(ctx, p, pairJob)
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
	if err != nil || latest != binding || !jobCurrent() {
		refuseBinding("baidu_recovery_account_unverified")
		return
	}
	if batch {
		write(w, http.StatusOK, map[string][]string{"results": results})
	} else {
		write(w, http.StatusOK, map[string]string{"result": results[0]})
	}
}

// baiduPairReceiptStillCurrent protects terminal history's read-only action, not
// the historical rows. Saved jobs must still belong to the authoritative
// original preset, even when a replacement kept the same provider and grant.
func (s *Server) baiduPairReceiptStillCurrent(ctx context.Context, p core.Principal, j *storageScheduleJob) bool {
	if ctx.Err() != nil {
		return false
	}
	s.storagePairPresetMu.Lock()
	defer s.storagePairPresetMu.Unlock()
	current := func() bool {
		s.storageScheduleMu.Lock()
		defer s.storageScheduleMu.Unlock()
		return s.storageSchedule == j && j.owner.Session == p.Session && baiduTerminalPairCheckName(j.status) != ""
	}
	if !current() {
		return false
	}
	if j.baiduPairPresetID == "" {
		return ctx.Err() == nil // Legacy explicit pair scope did not use a saved preset.
	}
	binding, err := s.gateway.BaiduRecoveryBinding(ctx, p)
	return err == nil && binding.MatchesPresetID(j.baiduPairPresetID) && ctx.Err() == nil && current()
}

func (s *Server) currentBaiduPairReceipt(session, folder string, grant [32]byte) (*storageScheduleJob, cloudstorage.BaiduFileDigest) {
	s.storageScheduleMu.Lock()
	defer s.storageScheduleMu.Unlock()
	j := s.storageSchedule
	if j == nil || j.provider != baiduPairSchedule || j.owner.Session != session ||
		folder == "" || j.status.Target != folder || grant == ([32]byte{}) || j.baiduGrantFingerprint != grant {
		return nil, cloudstorage.BaiduFileDigest{}
	}
	select {
	case <-j.done:
		if baiduTerminalPairCheckName(j.status) != "" {
			return j, j.status.baiduPairProof
		}
	default:
	}
	return nil, cloudstorage.BaiduFileDigest{}
}
