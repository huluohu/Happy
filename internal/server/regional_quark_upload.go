package server

import (
	"context"
	"net/http"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
)

type regionalQuarkUploadSource interface {
	PrepareQuarkUpload(context.Context, string, string, string, int) (string, error)
	CommitQuarkUpload(context.Context, string, string, []byte, func() bool) (cloudstorage.QuarkOwnedUploadResult, error)
	CheckQuarkUpload(context.Context, string, string, func() bool) (cloudstorage.QuarkOwnedUploadResult, error)
}

func (s *Server) regionalQuarkUpload(w http.ResponseWriter, r *http.Request, p core.Principal, c regionalStorageProvider, action string) {
	up, ok := c.(regionalQuarkUploadSource)
	st := c.Status(p.Session)
	if !ok || !st.QuarkOwnedWrite || !st.Connected {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	timeout := time.Now().Add(60 * time.Second)
	controller := http.NewResponseController(w)
	_ = controller.SetWriteDeadline(timeout.Add(time.Second))
	defer controller.SetWriteDeadline(time.Time{})
	call, stop := context.WithDeadline(r.Context(), timeout)
	defer stop()
	switch action {
	case "write/preview":
		var in struct {
			Name   string `json:"name"`
			SHA256 string `json:"sha256"`
			Size   int    `json:"size"`
		}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		nonce, e := up.PrepareQuarkUpload(call, p.Session, in.Name, in.SHA256, in.Size)
		if s.regionalAfterProvider(w, r, p, e) {
			write(w, 200, map[string]string{"review": nonce, "folder": st.Folder})
		}
	case "write/check":
		var in struct {
			Name string `json:"name"`
		}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		out, e := up.CheckQuarkUpload(call, p.Session, in.Name, func() bool { return s.runningBuildAuthority(r, p) == http.StatusOK })
		if s.regionalAfterProvider(w, r, p, e) {
			write(w, 200, out)
		}
	case "write/commit":
		nonce, data, ok := regionalReviewedUploadBody(w, r, cloudstorage.QuarkOwnedUploadLimit)
		if !ok {
			return
		}
		defer clear(data)
		out, e := up.CommitQuarkUpload(call, p.Session, nonce, data, func() bool { return s.runningBuildAuthority(r, p) == http.StatusOK })
		if s.regionalAfterProvider(w, r, p, e) {
			write(w, 200, out)
		}
	}
}
