package server

import (
	"context"
	"net/http"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/onedrive"
)

type regionalDropboxFillProvider interface {
	BeginDropboxWrite(string) (cloudstorage.BrowserStart, error)
	CompleteDropboxWrite(context.Context, string, string, string) error
	PrepareDropboxFill(context.Context, string, string, []cloudstorage.DropboxLocalFillFile, func(context.Context) error) (cloudstorage.DropboxFillReview, error)
	CommitDropboxFill(context.Context, string, string) ([]cloudstorage.DropboxFillRow, error)
	CancelDropboxFill(string, string) error
}

func (s *Server) ConfigureRegionalDropboxFill(id, secret, folder, journal string, audited ...http.RoundTripper) error {
	if !s.requireTLS {
		return cloudstorage.ErrInvalid
	}
	c, e := cloudstorage.NewDropboxFillBrowser(id, secret, s.origin, folder, journal, audited...)
	if e != nil {
		return e
	}
	if s.regionalStorage == nil {
		s.regionalStorage = map[string]regionalStorageProvider{}
	}
	s.regionalStorage["dropbox"] = c
	return nil
}

// Retry only the read-only local lock contention, never a provider write.
func retryDropboxLocalSnapshot(ctx context.Context, f func() error) error {
	for attempt := 0; ; attempt++ {
		e := f()
		if fb.ErrorCode(e) != "files_busy" || attempt >= 12 {
			return e
		}
		timer := time.NewTimer(35 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (s *Server) regionalDropboxFill(w http.ResponseWriter, r *http.Request, p core.Principal, action string, c regionalStorageProvider) {
	provider, ok := c.(regionalDropboxFillProvider)
	if !ok || !c.Status(p.Session).WriteAvailable {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	switch action {
	case "write/begin":
		var body struct{}
		if !decodeFrontendTLS(w, r, &body) {
			return
		}
		out, e := provider.BeginDropboxWrite(p.Session)
		if s.regionalAfterProvider(w, r, p, e) {
			write(w, 200, out)
		}
	case "write/complete":
		var body struct {
			State string `json:"state"`
			Code  string `json:"code"`
		}
		if !decodeFrontendTLS(w, r, &body) {
			return
		}
		e := provider.CompleteDropboxWrite(r.Context(), p.Session, body.State, body.Code)
		if s.regionalAfterProvider(w, r, p, e) {
			write(w, 200, c.Status(p.Session))
		}
	case "fill/preview", "fill/commit", "fill/cancel":
		var body struct {
			Folder  string `json:"folder"`
			Review  string `json:"reviewId"`
			Confirm bool   `json:"confirm"`
		}
		if !decodeFrontendTLS(w, r, &body) {
			return
		}
		if !c.Status(p.Session).WriteAuthorized {
			problem(w, 409, "cloud_storage_operation_refused")
			return
		}
		deadline := time.Now().Add(70 * time.Second)
		controller := http.NewResponseController(w)
		_ = controller.SetWriteDeadline(deadline)
		defer controller.SetWriteDeadline(time.Time{})
		ctx, cancel := context.WithDeadline(r.Context(), deadline)
		defer cancel()
		switch action {
		case "fill/preview":
			if body.Folder == "" || body.Review != "" || body.Confirm {
				problem(w, 400, "invalid_input")
				return
			}
			var proof core.OneDriveFillSourceProof
			var data []onedrive.FillSourceFile
			e := retryDropboxLocalSnapshot(ctx, func() error {
				var err error
				proof, data, err = s.gateway.SnapshotOneDriveFillSource(ctx, p, body.Folder)
				return err
			})
			if e != nil {
				s.regionalAfterProvider(w, r, p, e)
				return
			}
			defer func() {
				for _, v := range data {
					clear(v.Data)
				}
			}()
			source := make([]cloudstorage.DropboxLocalFillFile, 0, len(data))
			for _, item := range data {
				source = append(source, cloudstorage.DropboxLocalFillFile{Name: item.Name, Bytes: item.Data})
			}
			check := func(ctx context.Context) error {
				if s.runningBuildAuthority(r, p) != 200 {
					return cloudstorage.ErrScope
				}
				return retryDropboxLocalSnapshot(ctx, func() error { return s.gateway.VerifyOneDriveFillSource(ctx, p, proof) })
			}
			out, e := provider.PrepareDropboxFill(ctx, p.Session, proof.Name(), source, check)
			if s.regionalAfterProvider(w, r, p, e) {
				write(w, 200, out)
			}
		case "fill/commit":
			if body.Folder != "" || len(body.Review) != 43 || !body.Confirm {
				problem(w, 400, "confirmation_required")
				return
			}
			out, e := provider.CommitDropboxFill(ctx, p.Session, body.Review)
			if s.regionalAfterProvider(w, r, p, e) {
				write(w, 200, map[string]any{"rows": out})
			}
		case "fill/cancel":
			if body.Folder != "" || len(body.Review) != 43 || body.Confirm {
				problem(w, 400, "invalid_input")
				return
			}
			e := provider.CancelDropboxFill(p.Session, body.Review)
			if s.regionalAfterProvider(w, r, p, e) {
				write(w, 200, map[string]bool{"cancelled": true})
			}
		}
	}
}
