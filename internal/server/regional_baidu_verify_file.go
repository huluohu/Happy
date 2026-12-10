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
	VerifyBaiduFiles(context.Context, string, string, []cloudstorage.BaiduFileDigest, func() bool, func(string, string) bool) ([]string, error)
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
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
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
	results, err := verify.VerifyBaiduFiles(ctx, p.Session, grant, files, func() bool {
		return s.runningBuildAuthority(r, p) == http.StatusOK
	}, pinned)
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
	if batch {
		write(w, http.StatusOK, map[string][]string{"results": results})
	} else {
		write(w, http.StatusOK, map[string]string{"result": results[0]})
	}
}
