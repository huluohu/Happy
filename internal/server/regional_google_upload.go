package server

import (
	"context"
	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	"io"
	"net/http"
	"net/url"
	"time"
)

func (s *Server) ConfigureRegionalGooglePickerUpload(id, secret, folder, project, key, journal string, tr ...http.RoundTripper) error {
	return s.configureRegionalGoogleUpload(func(callback string) (*cloudstorage.BrowserConnection, error) {
		return cloudstorage.NewGooglePickerUploadBrowser(id, secret, callback, folder, project, key, journal, tr...)
	})
}

func (s *Server) ConfigureRegionalGoogleContainerUpload(id, secret, folder, project, key, journal, binding string, tr ...http.RoundTripper) error {
	return s.configureRegionalGoogleUpload(func(callback string) (*cloudstorage.BrowserConnection, error) {
		return cloudstorage.NewGoogleContainerUploadBrowser(id, secret, callback, folder, project, key, journal, binding, tr...)
	})
}

func (s *Server) configureRegionalGoogleUpload(connect func(string) (*cloudstorage.BrowserConnection, error)) error {
	u, e := url.Parse(s.origin)
	if !s.requireTLS || e != nil || (u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1") || s.gateway.AuthenticationMode() != "local-account" {
		return cloudstorage.ErrInvalid
	}
	c, e := connect(s.origin + regionalPrefix + "google/oauth/callback")
	if e != nil {
		return e
	}
	if s.regionalStorage == nil {
		s.regionalStorage = map[string]regionalStorageProvider{}
	}
	s.regionalStorage["google"] = c
	return nil
}

type regionalGoogleUploadSource interface {
	PrepareGoogleUpload(string, string, string, int) (string, error)
	CommitGoogleUpload(context.Context, string, string, []byte, func(context.Context) error) (cloudstorage.GoogleUploadReceipt, error)
	CheckGoogleUpload(context.Context, string, string, string, int) (cloudstorage.GoogleUploadReceipt, error)
}

func (s *Server) regionalGoogleUpload(w http.ResponseWriter, r *http.Request, p core.Principal, c regionalStorageProvider, action string) {
	up, ok := c.(regionalGoogleUploadSource)
	if !ok || !c.Status(p.Session).GoogleUpload {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	if action != "upload/commit" {
		var in struct {
			Name   string `json:"name"`
			SHA256 string `json:"sha256"`
			Size   int    `json:"size"`
		}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		if action == "upload/preview" {
			key, e := up.PrepareGoogleUpload(p.Session, in.Name, in.SHA256, in.Size)
			if s.regionalAfterProvider(w, r, p, e) {
				write(w, 200, map[string]string{"review": key})
			}
		} else {
			ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
			defer cancel()
			receipt, e := up.CheckGoogleUpload(ctx, p.Session, in.Name, in.SHA256, in.Size)
			if s.regionalAfterProvider(w, r, p, e) {
				write(w, 200, receipt)
			}
		}
		return
	}
	ticket := r.Header.Values("X-Happy-Upload-Review")
	if len(ticket) != 1 || len(ticket[0]) != 43 || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/octet-stream" ||
		len(r.Header.Values("Content-Encoding")) != 0 || len(r.TransferEncoding) != 0 || r.ContentLength < 1 || r.ContentLength > cloudstorage.GoogleUploadLimit {
		problem(w, 400, "invalid_input")
		return
	}
	data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, cloudstorage.GoogleUploadLimit))
	defer clear(data)
	if e != nil || int64(len(data)) != r.ContentLength {
		problem(w, 400, "invalid_input")
		return
	}
	ctl := http.NewResponseController(w)
	_ = ctl.SetWriteDeadline(time.Now().Add(57 * time.Second))
	defer ctl.SetWriteDeadline(time.Time{})
	receipt, e := up.CommitGoogleUpload(r.Context(), p.Session, ticket[0], data, func(ctx context.Context) error {
		if ctx.Err() != nil || s.runningBuildAuthority(r, p) != 200 {
			return cloudstorage.ErrScope
		}
		return nil
	})
	if s.regionalAfterProvider(w, r, p, e) {
		write(w, 200, receipt)
	}
}
