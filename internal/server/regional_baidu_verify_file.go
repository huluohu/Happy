package server

import (
	"context"
	"net/http"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
)

type regionalBaiduFileVerifier interface {
	VerifyBaiduFile(context.Context, string, string, string, int, func() bool) (string, error)
}

func (s *Server) regionalBaiduVerifyFile(w http.ResponseWriter, r *http.Request, p core.Principal, c regionalStorageProvider) {
	verify, ok := c.(regionalBaiduFileVerifier)
	state := c.Status(p.Session)
	if !ok || !state.Directory || !state.Connected {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	var in struct {
		Name   string `json:"name"`
		SHA256 string `json:"sha256"`
		Size   int    `json:"size"`
	}
	if !decodeFrontendTLS(w, r, &in) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	result, e := verify.VerifyBaiduFile(ctx, p.Session, in.Name, in.SHA256, in.Size, func() bool {
		return s.runningBuildAuthority(r, p) == http.StatusOK
	})
	if s.regionalAfterProvider(w, r, p, e) {
		write(w, http.StatusOK, map[string]string{"result": result})
	}
}

type regionalBaiduFilesVerifier interface {
	VerifyBaiduFiles(context.Context, string, []cloudstorage.BaiduFileDigest, func() bool) ([]string, error)
}

func (s *Server) regionalBaiduVerifyFiles(w http.ResponseWriter, r *http.Request, p core.Principal, c regionalStorageProvider) {
	verify, ok := c.(regionalBaiduFilesVerifier)
	state := c.Status(p.Session)
	if !ok || !state.Directory || !state.Connected {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	var in struct {
		Files []cloudstorage.BaiduFileDigest `json:"files"`
	}
	if !decodeFrontendTLS(w, r, &in) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	results, err := verify.VerifyBaiduFiles(ctx, p.Session, in.Files, func() bool {
		return s.runningBuildAuthority(r, p) == http.StatusOK
	})
	if s.regionalAfterProvider(w, r, p, err) {
		write(w, http.StatusOK, map[string][]string{"results": results})
	}
}
