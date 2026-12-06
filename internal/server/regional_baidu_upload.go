package server

import (
	"context"
	"errors"
	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	"io"
	"net/http"
	"net/url"
)

func (s *Server) ConfigureRegionalBaiduUpload(id, secret, folder, callback, journal, journalIdentity, fingerprint string, tr ...http.RoundTripper) error {
	return s.configureBaiduUpload(id, secret, folder, callback, "", journal, journalIdentity, fingerprint, nil, false, tr...)
}

func (s *Server) ConfigureRegionalBaiduRelayedManualUpload(id, secret, folder, callback, relay, journal, journalIdentity, fingerprint string, currentData func() bool, tr ...http.RoundTripper) error {
	if relay == "" || currentData == nil {
		return cloudstorage.ErrInvalid
	}
	return s.configureBaiduUpload(id, secret, folder, callback, relay, journal, journalIdentity, fingerprint, currentData, false, tr...)
}

func (s *Server) ConfigureRegionalBaiduRelayedSync(id, secret, folder, callback, relay, journal, journalIdentity, fingerprint string, currentData func() bool, tr ...http.RoundTripper) error {
	if relay == "" || currentData == nil {
		return cloudstorage.ErrInvalid
	}
	return s.configureBaiduUpload(id, secret, folder, callback, relay, journal, journalIdentity, fingerprint, currentData, true, tr...)
}

func (s *Server) configureBaiduUpload(id, secret, folder, callback, relay, journal, journalIdentity, fingerprint string, currentData func() bool, sync bool, tr ...http.RoundTripper) error {
	u, e := url.Parse(s.origin)
	cb, ce := url.Parse(callback)
	if e != nil || ce != nil || !s.requireTLS || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") || u.Port() == cb.Port() || s.gateway.AuthenticationMode() != "local-account" {
		return cloudstorage.ErrInvalid
	}
	var c *cloudstorage.BrowserConnection
	if relay == "" {
		c, e = cloudstorage.NewBaiduDirectoryUploadBrowser(id, secret, callback, folder, journal, journalIdentity, fingerprint, tr...)
	} else if sync {
		c, e = cloudstorage.NewBaiduRelayedSyncBrowser(id, secret, callback, folder, relay, journal, journalIdentity, fingerprint, currentData, tr...)
	} else {
		c, e = cloudstorage.NewBaiduRelayedManualUploadBrowser(id, secret, callback, folder, relay, journal, journalIdentity, fingerprint, currentData, tr...)
	}
	if e != nil {
		return e
	}
	if s.regionalStorage == nil {
		s.regionalStorage = map[string]regionalStorageProvider{}
	}
	s.regionalStorage["baidu"] = c
	return nil
}

type regionalBaiduUploadSource interface {
	PrepareBaiduUpload(string, string, string, int) (string, error)
	CommitBaiduUpload(context.Context, string, string, []byte) (cloudstorage.BaiduUploadReceipt, error)
}

func (s *Server) regionalBaiduUpload(w http.ResponseWriter, r *http.Request, p core.Principal, c regionalStorageProvider, commit bool) {
	up, ok := c.(regionalBaiduUploadSource)
	if !ok || !c.Status(p.Session).BaiduUpload {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	if !commit {
		var in struct {
			Name   string `json:"name"`
			SHA256 string `json:"sha256"`
			Size   int    `json:"size"`
		}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		key, e := up.PrepareBaiduUpload(p.Session, in.Name, in.SHA256, in.Size)
		if s.regionalAfterProvider(w, r, p, e) {
			write(w, 200, map[string]string{"review": key})
		}
		return
	}
	ticket := r.Header.Values("X-Happy-Upload-Review")
	if len(ticket) != 1 || len(ticket[0]) != 43 || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/octet-stream" ||
		len(r.Header.Values("Content-Encoding")) != 0 || len(r.TransferEncoding) != 0 || r.ContentLength < 1 || r.ContentLength > cloudstorage.BaiduUploadLimit {
		problem(w, 400, "invalid_input")
		return
	}
	data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, cloudstorage.BaiduUploadLimit))
	defer clear(data)
	if e != nil || int64(len(data)) != r.ContentLength {
		problem(w, 400, "invalid_input")
		return
	}
	if st := s.runningBuildAuthority(r, p); st != 200 {
		problem(w, st, "cloud_storage_owner_required")
		return
	}
	receipt, e := up.CommitBaiduUpload(r.Context(), p.Session, ticket[0], data)
	if errors.Is(e, cloudstorage.ErrBaiduUploadReserved) {
		if s.regionalAfterProvider(w, r, p, nil) {
			write(w, 200, cloudstorage.BaiduUploadReceipt{Status: "reserved"})
		}
		return
	}
	if s.regionalAfterProvider(w, r, p, e) {
		write(w, 200, receipt)
	}
}
