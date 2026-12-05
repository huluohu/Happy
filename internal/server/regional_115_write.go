package server

import (
	"context"
	"io"
	"net/http"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
)

type regional115UploadSource interface {
	Prepare115Upload(context.Context, string, string, string, int) (string, error)
	Commit115Upload(context.Context, string, string, []byte, func() bool) (cloudstorage.Reference115WriteResult, error)
	Check115Upload(context.Context, string, string) (cloudstorage.Reference115WriteResult, error)
}

func (s *Server) reference115Upload(w http.ResponseWriter, r *http.Request, p core.Principal, c regionalStorageProvider, action string) {
	up, ok := c.(regional115UploadSource)
	st := c.Status(p.Session)
	if !ok || !st.Reference115Write || !st.Connected {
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
		nonce, e := up.Prepare115Upload(call, p.Session, in.Name, in.SHA256, in.Size)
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
		out, e := up.Check115Upload(call, p.Session, in.Name)
		if s.regionalAfterProvider(w, r, p, e) {
			write(w, 200, out)
		}
	case "write/commit":
		nonce, data, ok := regionalReviewedUploadBody(w, r, cloudstorage.Reference115UploadLimit)
		if !ok {
			return
		}
		defer clear(data)
		out, e := up.Commit115Upload(call, p.Session, nonce, data, func() bool { return s.runningBuildAuthority(r, p) == http.StatusOK })
		if s.regionalAfterProvider(w, r, p, e) {
			write(w, 200, out)
		}
	}
}

func regionalReviewedUploadBody(w http.ResponseWriter, r *http.Request, limit int64) (string, []byte, bool) {
	h := r.Header.Values("X-Happy-Upload-Review")
	if len(h) != 1 || len(h[0]) != 43 || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/octet-stream" ||
		len(r.Header.Values("Content-Encoding")) != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 ||
		r.ContentLength < 1 || r.ContentLength > limit {
		problem(w, 400, "invalid_input")
		return "", nil, false
	}
	data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if e != nil || int64(len(data)) != r.ContentLength {
		clear(data)
		problem(w, 400, "invalid_input")
		return "", nil, false
	}
	return h[0], data, true
}
