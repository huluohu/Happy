package server

import (
	"context"
	"crypto/hmac"
	"errors"
	"net/http"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
)

type regionalBaiduSource interface {
	WithBaiduImportSource(context.Context, string, cloudstorage.Entry, func(context.Context, cloudstorage.Download) error) error
}

type regionalAlipanReferenceImportSource interface {
	WithAlipanReferenceImportSource(context.Context, string, cloudstorage.Entry, func(context.Context, cloudstorage.Download) error) error
}

func (s *Server) regionalSingleImport(w http.ResponseWriter, r *http.Request, p core.Principal, providerName string, provider regionalStorageProvider) {
	// The caller binds the concrete provider before any local or remote work.
	var source func(context.Context, string, cloudstorage.Entry, func(context.Context, cloudstorage.Download) error) error
	if providerName == "baidu" {
		if impl, ok := provider.(regionalBaiduSource); ok {
			source = impl.WithBaiduImportSource
		}
	}
	if providerName == "alipan-reference" {
		if impl, ok := provider.(regionalAlipanReferenceImportSource); ok {
			source = impl.WithAlipanReferenceImportSource
		}
	}
	if providerName == cloudstorage.OfficialAlipanProvider {
		type officialAlipanSource interface {
			WithOfficialAlipanImportSource(context.Context, string, cloudstorage.Entry, func(context.Context, cloudstorage.Download) error) error
		}
		if impl, ok := provider.(officialAlipanSource); ok {
			source = impl.WithOfficialAlipanImportSource
		}
	}
	if providerName == cloudstorage.Reference115Provider {
		type referenceSource interface {
			With115ReferenceImportSource(context.Context, string, cloudstorage.Entry, func(context.Context, cloudstorage.Download) error) error
		}
		if impl, ok := provider.(referenceSource); ok {
			source = impl.With115ReferenceImportSource
		}
	}
	if providerName == cloudstorage.Official115Provider {
		type officialSource interface {
			WithOfficial115ImportSource(context.Context, string, cloudstorage.Entry, func(context.Context, cloudstorage.Download) error) error
		}
		if impl, ok := provider.(officialSource); ok {
			source = impl.WithOfficial115ImportSource
		}
	}
	if providerName == cloudstorage.QuarkOwnedProvider {
		if impl, ok := provider.(*cloudstorage.QuarkOwnedBrowser); ok {
			source = impl.WithQuarkOwnedImportSource
		}
	}
	if source == nil {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	var in struct {
		Selected    cloudstorage.Entry     `json:"selected"`
		Destination fb.FolderUploadRequest `json:"destination"`
		Confirm     bool                   `json:"confirm"`
	}
	if r.Header.Get("Content-Encoding") != "" || len(r.Trailer) > 0 || len(r.TransferEncoding) > 0 {
		problem(w, 415, "content_type")
		return
	}
	var ali *cloudstorage.ReviewedAlipanImport
	var aliSource alipanImportSelection
	var aliTarget string
	var bound interface {
		Read(context.Context, cloudstorage.Entry, func(context.Context, cloudstorage.Download, cloudstorage.BaiduImportPublish) error) error
	}
	if providerName == "baidu" && r.URL.Path == regionalPrefix+"baidu/import-reviewed" {
		// An old client uses the original strict /import schema. The reviewed
		// route never accepts that body or falls back to the current lease.
		var wire struct {
			Selected    cloudstorage.Entry             `json:"selected"`
			Destination fb.FolderUploadRequest         `json:"destination"`
			Confirm     bool                           `json:"confirm"`
			Review      cloudstorage.BaiduImportReview `json:"review"`
		}
		if !decodeFrontendTLS(w, r, &wire) {
			return
		}
		c, ok := provider.(*cloudstorage.BrowserConnection)
		if !ok {
			problem(w, 404, "cloud_storage_unavailable")
			return
		}
		var err error
		bound, err = c.BindBaiduImport(p.Session, wire.Review)
		if err != nil {
			problem(w, http.StatusPreconditionFailed, "baidu_import_review_changed")
			return
		}
		in.Selected, in.Destination, in.Confirm = wire.Selected, wire.Destination, wire.Confirm
	} else if providerName == cloudstorage.OfficialAlipanProvider && r.URL.Path == regionalPrefix+"alipan-open/import-reviewed" {
		var wire struct {
			Selected    cloudstorage.Entry              `json:"selected"`
			Destination fb.FolderUploadRequest          `json:"destination"`
			Confirm     bool                            `json:"confirm"`
			Review      cloudstorage.AlipanImportReview `json:"review"`
			Target      string                          `json:"target"`
		}
		if !decodeFrontendTLS(w, r, &wire) {
			return
		}
		c, ok := provider.(*cloudstorage.BrowserConnection)
		if !ok {
			problem(w, 404, "cloud_storage_unavailable")
			return
		}
		var err error
		ali, err = c.BindAlipanImport(p.Session, wire.Review)
		if err != nil {
			problem(w, http.StatusPreconditionFailed, "alipan_import_review_changed")
			return
		}
		if len(wire.Target) != 64 {
			problem(w, 400, "invalid_input")
			return
		}
		bound = ali
		aliTarget = wire.Target
		aliSource = alipanImportSelection{wire.Selected, wire.Review}
		in.Selected, in.Destination, in.Confirm = wire.Selected, wire.Destination, wire.Confirm
	} else if !decodeFrontendTLS(w, r, &in) {
		return
	}
	if !in.Confirm || !folderIDWire.MatchString(in.Destination.Parent) || in.Destination.Name != in.Selected.Name ||
		fb.ValidateName(in.Destination.Name) != nil || in.Destination.ParentRevision == 0 ||
		in.Destination.Version == 0 || in.Destination.Generation == 0 {
		problem(w, 400, "invalid_input")
		return
	}
	deadline := time.Now().Add(65 * time.Second)
	writer := http.NewResponseController(w)
	_ = writer.SetWriteDeadline(deadline)
	defer writer.SetWriteDeadline(time.Time{})
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()

	// Read the exact destination before spending a provider download. A new
	// mutation at any point is checked again by the atomically guarded Upload.
	check := func(v *fb.FolderMedia, a fb.Access) error {
		info, e := v.List(a, in.Destination.Parent)
		if e != nil {
			return e
		}
		if info.Current.Revision != in.Destination.ParentRevision || info.Version != in.Destination.Version || info.Generation != in.Destination.Generation {
			return &fb.Error{Code: "files_conflict"}
		}
		if ali != nil {
			_, seal, err := s.alipanTarget(p, aliSource, a, info)
			if err != nil {
				return err
			}
			if !hmac.Equal([]byte(seal), []byte(aliTarget)) {
				return &fb.Error{Code: "files_conflict"}
			}
		}
		for _, x := range append(info.Items, info.Trash...) {
			if fb.NameKey(x.Name) == fb.NameKey(in.Destination.Name) {
				return &fb.Error{Code: "files_conflict"}
			}
		}
		for _, x := range info.Children {
			if fb.NameKey(x.Name) == fb.NameKey(in.Destination.Name) {
				return &fb.Error{Code: "files_conflict"}
			}
		}
		return nil
	}
	e := s.gateway.WithEnrolledFolderMedia(ctx, p, check)
	if e != nil {
		fileInitializationProblem(w, e)
		return
	}
	var imported fb.Item
	var localFailure error
	consume := func(call context.Context, file cloudstorage.Download, publish cloudstorage.BaiduImportPublish) error {
		if s.runningBuildAuthority(r, p) != 200 || call.Err() != nil {
			return cloudstorage.ErrScope
		}
		mediaCtx := call
		if bound != nil && providerName == cloudstorage.OfficialAlipanProvider {
			// Keep the request deadline and local owner authority. A provider
			// disconnect during staging must still allow private stage cleanup;
			// the original call and grant are checked again by publish.
			mediaCtx = ctx
		}
		localFailure = s.gateway.WithEnrolledFolderMedia(mediaCtx, p, func(v *fb.FolderMedia, a fb.Access) error {
			if bound != nil && providerName == cloudstorage.OfficialAlipanProvider {
				var uploadErr error
				if err := check(v, a); err != nil {
					return err
				}
				imported, uploadErr = v.UploadGuarded(a, in.Destination, file.Data, file.SHA256, publish)
				if uploadErr == nil && imported.SHA256 != file.SHA256 {
					return &fb.Error{Code: "files_storage_uncertain"}
				}
				return uploadErr
			}
			commit := func() error {
				var uploadErr error
				imported, uploadErr = v.Upload(a, in.Destination, file.Data)
				if uploadErr == nil && imported.SHA256 != file.SHA256 {
					return &fb.Error{Code: "files_storage_uncertain"}
				}
				return uploadErr
			}
			if bound != nil {
				if publish == nil {
					return cloudstorage.ErrScope
				}
				return publish(commit)
			}
			return commit()
		})
		return localFailure
	}
	if bound != nil {
		e = bound.Read(ctx, in.Selected, consume)
		if providerName == cloudstorage.OfficialAlipanProvider && errors.Is(e, cloudstorage.ErrAlipanReviewChanged) && s.runningBuildAuthority(r, p) == http.StatusOK {
			problem(w, http.StatusPreconditionFailed, "alipan_import_review_changed")
			return
		}
		if providerName == "baidu" && errors.Is(e, cloudstorage.ErrScope) && s.runningBuildAuthority(r, p) == http.StatusOK {
			problem(w, http.StatusPreconditionFailed, "baidu_import_review_changed")
			return
		}
	} else {
		e = source(ctx, p.Session, in.Selected, func(call context.Context, file cloudstorage.Download) error { return consume(call, file, nil) })
	}
	if localFailure != nil {
		fileInitializationProblem(w, localFailure)
		return
	}
	if providerName == "baidu" && errors.Is(e, cloudstorage.ErrBaiduGrant) && s.runningBuildAuthority(r, p) == http.StatusOK {
		problem(w, http.StatusGone, "cloud_storage_grant_expired")
		return
	}
	if !s.regionalAfterProvider(w, r, p, e) {
		return
	}
	if ali != nil {
		if !ali.Active() || ctx.Err() != nil || !alipanStoredID.MatchString(imported.ID) || imported.Name != in.Selected.Name || imported.Bytes != in.Selected.Bytes || imported.Revision != 1 || imported.Trashed {
			problem(w, 503, "files_storage_uncertain")
			return
		}
		write(w, 201, struct {
			fb.Item
			Target string `json:"target"`
		}{imported, aliTarget})
		return
	}
	write(w, 201, imported)
}
