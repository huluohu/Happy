package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
)

type regionalBaiduFilesVerifier interface {
	VerifyBaiduFiles(context.Context, string, []cloudstorage.BaiduFileDigest, func() bool, func(string, string) bool) ([]string, error)
}

func (s *Server) regionalBaiduVerifyFiles(w http.ResponseWriter, r *http.Request, p core.Principal, c regionalStorageProvider, batch bool) {
	verify, ok := c.(regionalBaiduFilesVerifier)
	state := c.Status(p.Session)
	if !ok || !state.Directory || !state.Connected {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	timeout := 45 * time.Second
	var files []cloudstorage.BaiduFileDigest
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
		var file cloudstorage.BaiduFileDigest
		if !decodeFrontendTLS(w, r, &file) {
			return
		}
		files = []cloudstorage.BaiduFileDigest{file}
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	binding, err := s.gateway.BaiduRecoveryBinding(ctx, p)
	refuseAccount := func() {
		if status := s.runningBuildAuthority(r, p); status != 200 {
			problem(w, status, "cloud_storage_owner_required")
			return
		}
		problem(w, http.StatusPreconditionFailed, "baidu_recovery_account_unverified")
	}
	if err != nil {
		refuseAccount()
		return
	}
	var pinned func(string, string) bool
	if binding.Pinned() {
		pinned = binding.Matches
	}
	results, err := verify.VerifyBaiduFiles(ctx, p.Session, files, func() bool {
		return s.runningBuildAuthority(r, p) == http.StatusOK
	}, pinned)
	if errors.Is(err, cloudstorage.ErrBaiduRecoveryAccount) {
		refuseAccount()
		return
	}
	if !s.regionalAfterProvider(w, r, p, err) {
		return
	}
	latest, err := s.gateway.BaiduRecoveryBinding(ctx, p)
	if err != nil || latest != binding {
		refuseAccount()
		return
	}
	if batch {
		write(w, http.StatusOK, map[string][]string{"results": results})
	} else {
		write(w, http.StatusOK, map[string]string{"result": results[0]})
	}
}
