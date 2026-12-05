package server

import (
	"context"
	"errors"
	fb "happy.local/happy/internal/filebrowser"
	"io"
	"mime"
	"net/http"
	"net/url"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/onedrive"
)

const uploadPreviewLimit = 16 << 20

func (s *Server) ConfigureOneDriveUpload(w *onedrive.UploadWorkflow) error {
	if s.oneDriveUpload != nil || s.oneDrive == nil || !s.requireTLS || w == nil || s.gateway.AuthenticationMode() != "local-account" {
		return errors.New("onedrive_upload_requires_enrolled_https")
	}
	s.oneDriveUpload = w
	return nil
}
func (s *Server) oneDriveUploadCallback(w http.ResponseWriter, r *http.Request) {
	if !s.requireTLS || r.TLS == nil {
		problem(w, 403, "tls_required")
		return
	}
	if r.Method != "GET" || r.ContentLength != 0 || r.URL.RawPath != "" || len(r.URL.RawQuery) > 12000 {
		problem(w, 400, "onedrive_callback_invalid")
		return
	}
	if q, e := url.ParseQuery(r.URL.RawQuery); e == nil && len(q["state"]) == 1 && len(q["code"]) == 1 && !q.Has("error") && s.oneDriveUpload != nil {
		_ = s.oneDriveUpload.Stage(q.Get("state"), q.Get("code"))
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	_, _ = io.WriteString(w, "<!doctype html><html lang=zh><meta charset=utf-8><title>Happy · OneDrive</title><p>请关闭此页，回到 Happy 继续。<p>Close this tab and return to Happy.</html>")
}
func (s *Server) oneDriveUploadManagement(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if !s.requireTLS || r.TLS == nil || p.Role != "owner" || p.Scoped || p.Session == "" || s.gateway.AuthenticationMode() != "local-account" {
		problem(w, 403, "onedrive_owner_required")
		return
	}
	if len(r.Header.Values("X-Happy-Session")) != 1 {
		problem(w, 401, "unauthorized")
		return
	}
	if sites := r.Header.Values("Sec-Fetch-Site"); len(sites) > 1 || (len(sites) == 1 && sites[0] != "same-origin" && sites[0] != "none") {
		problem(w, 403, "origin_denied")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.URL.EscapedPath() != r.URL.Path {
		problem(w, 400, "invalid_input")
		return
	}
	f := s.oneDriveUpload
	if r.URL.Path == "/api/onedrive/upload/status" {
		if r.Method != "GET" || r.ContentLength != 0 {
			problem(w, 405, "method")
			return
		}
		status := onedrive.UploadStatus{}
		if f != nil {
			status = f.Status(p.Actor, p.Session)
		}
		write(w, 200, status)
		return
	}
	if f == nil {
		problem(w, 404, "onedrive_upload_unavailable")
		return
	}
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	if r.Header.Get("Content-Encoding") != "" || len(r.Trailer) > 0 {
		problem(w, 415, "content_type")
		return
	}
	if r.URL.Path != "/api/onedrive/upload/disconnect" {
		select {
		case s.oneDriveControls <- struct{}{}:
			defer func() { <-s.oneDriveControls }()
		default:
			problem(w, 429, "onedrive_busy")
			return
		}
	}
	if r.URL.Path == "/api/onedrive/upload/preview" {
		name, data, ok := decodeOneDriveLocalFile(w, r)
		if !ok {
			return
		}
		defer clear(data)
		v, e := f.Preview(p.Actor, p.Session, name, data)
		if e != nil {
			oneDriveUploadProblem(w, e)
			return
		}
		write(w, 200, v)
		return
	}
	switch r.URL.Path {
	case "/api/onedrive/upload/fill/preview", "/api/onedrive/upload/fill/commit", "/api/onedrive/upload/fill/cancel":
		s.oneDriveFillManagement(w, r, p)
		return
	}
	var input struct {
		ReviewID string `json:"reviewId"`
		Confirm  bool   `json:"confirm"`
	}
	if !decodeLimit(w, r, &input, 2048) {
		return
	}
	if (input.ReviewID != "" || input.Confirm) && r.URL.Path != "/api/onedrive/upload/commit" && r.URL.Path != "/api/onedrive/upload/cancel" {
		problem(w, 400, "invalid_input")
		return
	}
	switch r.URL.Path {
	case "/api/onedrive/upload/connect":
		v, e := f.Begin(p.Actor, p.Session)
		if e != nil {
			oneDriveUploadProblem(w, e)
			return
		}
		write(w, 200, v)
	case "/api/onedrive/upload/advance":
		v, e := f.Advance(r.Context(), p.Actor, p.Session)
		if e != nil {
			oneDriveUploadProblem(w, e)
			return
		}
		write(w, 200, v)
	case "/api/onedrive/upload/disconnect":
		if e := f.Disconnect(p.Actor); e != nil {
			oneDriveUploadProblem(w, e)
			return
		}
		if !s.stopStorageSchedule(r.Context(), p.Session, oneDrivePairSchedule) {
			oneDriveUploadProblem(w, onedrive.ErrConnectionBusy)
			return
		}
		write(w, 200, f.Status(p.Actor, p.Session))
	case "/api/onedrive/upload/cancel":
		if input.Confirm {
			problem(w, 400, "invalid_input")
			return
		}
		if e := f.CancelReview(p.Actor, p.Session, input.ReviewID); e != nil {
			oneDriveUploadProblem(w, e)
			return
		}
		write(w, 200, f.Status(p.Actor, p.Session))
	case "/api/onedrive/upload/commit":
		if !input.Confirm {
			problem(w, 400, "confirmation_required")
			return
		}
		v, e := f.Commit(r.Context(), p.Actor, p.Session, input.ReviewID)
		if e != nil {
			oneDriveUploadProblem(w, e)
			return
		}
		write(w, 200, v)
	}
}
func decodeOneDriveLocalFile(w http.ResponseWriter, r *http.Request) (string, []byte, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, uploadPreviewLimit+(16<<10))
	m, e := r.MultipartReader()
	if e != nil {
		problem(w, 415, "content_type")
		return "", nil, false
	}
	part, e := m.NextRawPart()
	if e != nil || part.FormName() != "file" || part.Header.Get("Content-Transfer-Encoding") != "" {
		problem(w, 400, "invalid_input")
		return "", nil, false
	}
	disposition, param, e := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
	name := param["filename"]
	if e != nil || disposition != "form-data" || name == "" || len(name) > 240 {
		problem(w, 400, "invalid_input")
		return "", nil, false
	}
	data, e := io.ReadAll(io.LimitReader(part, uploadPreviewLimit+1))
	if e != nil || len(data) < 1 || len(data) > uploadPreviewLimit {
		clear(data)
		problem(w, 413, "onedrive_read_limit")
		return "", nil, false
	}
	if _, e = m.NextRawPart(); e != io.EOF {
		clear(data)
		problem(w, 400, "invalid_input")
		return "", nil, false
	}
	return name, data, true
}
func oneDriveUploadProblem(w http.ResponseWriter, e error) {
	var files *fb.Error
	if errors.As(e, &files) {
		switch files.Code {
		case "files_fill_changed":
			problem(w, 409, "files_fill_changed")
		case "files_fill_limit":
			problem(w, 413, "files_fill_limit")
		default:
			fileInitializationProblem(w, e)
		}
		return
	}

	switch {
	case errors.Is(e, onedrive.ErrDisconnected):
		problem(w, 409, "onedrive_disconnected")
	case errors.Is(e, onedrive.ErrConsent):
		problem(w, 409, "onedrive_consent")
	case errors.Is(e, onedrive.ErrOutsideFolder):
		problem(w, 404, "onedrive_item_unavailable")
	case errors.Is(e, onedrive.ErrUploadInvalid), errors.Is(e, onedrive.ErrFillSource):
		problem(w, 400, "onedrive_upload_invalid")
	case errors.Is(e, onedrive.ErrConnectionBusy):
		problem(w, 409, "onedrive_busy")
	case errors.Is(e, onedrive.ErrUploadConflict):
		problem(w, 409, "onedrive_upload_conflict")
	case errors.Is(e, onedrive.ErrUploadUnconfirmed):
		problem(w, 409, "onedrive_upload_unconfirmed")
	case errors.Is(e, onedrive.ErrUploadJournal):
		problem(w, 503, "onedrive_upload_journal")
	default:
		problem(w, 502, "onedrive_provider")
	}
}

func (s *Server) oneDriveFillManagement(w http.ResponseWriter, r *http.Request, p core.Principal) {
	f := s.oneDriveUpload
	var input struct {
		Folder   string `json:"folderId"`
		ReviewID string `json:"reviewId"`
		Confirm  bool   `json:"confirm"`
	}
	if !decodeLimit(w, r, &input, 2048) {
		return
	}
	// These actions remain synchronous, cancellable, bounded and scoped.
	// A batch never schedules background transfers after a lost connection.
	deadline := time.Now().Add(65 * time.Second)
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(deadline)
	defer rc.SetWriteDeadline(time.Time{})
	ctx, done := context.WithDeadline(r.Context(), deadline)
	defer done()
	switch r.URL.Path {
	case "/api/onedrive/upload/fill/preview":
		if input.Folder == "" || input.ReviewID != "" || input.Confirm {
			problem(w, 400, "invalid_input")
			return
		}
		status := f.Status(p.Actor, p.Session)
		if status.Phase != "connected" || !status.Ready {
			problem(w, 409, "onedrive_disconnected")
			return
		}
		proof, data, e := s.gateway.SnapshotOneDriveFillSource(ctx, p, input.Folder)
		if e != nil {
			oneDriveUploadProblem(w, e)
			return
		}
		defer func() {
			for _, v := range data {
				clear(v.Data)
			}
		}()
		check := func(call context.Context) error { return s.gateway.VerifyOneDriveFillSource(call, p, proof) }
		reviewed, e := f.PrepareBoundFill(ctx, p.Actor, p.Session, data, proof.Name(), check)
		if e != nil {
			oneDriveUploadProblem(w, e)
			return
		}
		write(w, 200, reviewed)
	case "/api/onedrive/upload/fill/commit":
		if input.Folder != "" || !input.Confirm || input.ReviewID == "" {
			problem(w, 400, "confirmation_required")
			return
		}
		out, e := f.CommitFill(ctx, p.Actor, p.Session, input.ReviewID)
		if e != nil {
			oneDriveUploadProblem(w, e)
			return
		}
		write(w, 200, out)
	case "/api/onedrive/upload/fill/cancel":
		if input.Folder != "" || input.Confirm || input.ReviewID == "" {
			problem(w, 400, "invalid_input")
			return
		}
		if e := f.CancelFill(p.Actor, p.Session, input.ReviewID); e != nil {
			oneDriveUploadProblem(w, e)
			return
		}
		write(w, 200, f.Status(p.Actor, p.Session))
	}
}
