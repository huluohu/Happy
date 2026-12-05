package server

import (
	"context"
	"net/http"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
)

type regionalAlipanUploadSource interface {
	PrepareAlipanSelectedUpload(context.Context, string, string, string, string, int) (string, string, error)
	CommitAlipanUpload(context.Context, string, string, []byte, func() bool) (cloudstorage.AlipanUploadReceipt, error)
	CheckAlipanSelectedUpload(context.Context, string, string, string) (cloudstorage.AlipanUploadReceipt, error)
}

func (s *Server) regionalAlipanUpload(w http.ResponseWriter, r *http.Request, p core.Principal, c regionalStorageProvider, action string) {
	up, ok := c.(regionalAlipanUploadSource)
	st := c.Status(p.Session)
	if !ok || !st.Connected || (!st.AlipanWrite && !(st.AlipanRecovery && action == "write/check")) {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	timeout := time.Now().Add(60 * time.Second)
	ctrl := http.NewResponseController(w)
	_ = ctrl.SetWriteDeadline(timeout.Add(time.Second))
	defer ctrl.SetWriteDeadline(time.Time{})
	call, stop := context.WithDeadline(r.Context(), timeout)
	defer stop()
	if action == "write/check" {
		var in struct {
			Name      string `json:"name"`
			Selection string `json:"selection,omitempty"`
		}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		out, err := up.CheckAlipanSelectedUpload(call, p.Session, in.Selection, in.Name)
		if s.regionalAfterProvider(w, r, p, err) {
			write(w, 200, out)
		}
		return
	}
	if action == "write/preview" {
		var in struct {
			Name      string `json:"name"`
			Selection string `json:"selection,omitempty"`
			SHA       string `json:"sha256"`
			Size      int    `json:"size"`
		}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		nonce, folder, err := up.PrepareAlipanSelectedUpload(call, p.Session, in.Selection, in.Name, in.SHA, in.Size)
		if s.regionalAfterProvider(w, r, p, err) {
			write(w, 200, map[string]string{"review": nonce, "folder": folder})
		}
		return
	}
	nonce, data, ok := regionalReviewedUploadBody(w, r, cloudstorage.AlipanOwnedUploadLimit)
	if !ok {
		return
	}
	defer clear(data)
	out, err := up.CommitAlipanUpload(call, p.Session, nonce, data, func() bool {
		return s.runningBuildAuthority(r, p) == http.StatusOK
	})
	if s.regionalAfterProvider(w, r, p, err) {
		write(w, 200, out)
	}
}
