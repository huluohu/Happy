package server

import (
	"context"
	"net/http"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/onedrive"
)

type regionalBaiduFillSource interface {
	PrepareBaiduFill(context.Context, string, string, string, []cloudstorage.BaiduCompareFile, func(context.Context) error) (cloudstorage.BaiduFillReview, error)
	CommitBaiduFill(context.Context, string, string, string, string, []cloudstorage.BaiduCompareFile, func(context.Context) error) (cloudstorage.BaiduFillResult, error)
}

func (s *Server) regionalBaiduFill(w http.ResponseWriter, r *http.Request, p core.Principal, c regionalStorageProvider, commit bool) {
	source, ok := c.(regionalBaiduFillSource)
	if !ok || !c.Status(p.Session).BaiduScheduleUpload {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	var in struct {
		Folder  string `json:"folder"`
		Review  string `json:"review"`
		Confirm bool   `json:"confirm"`
	}
	if !decodeFrontendTLS(w, r, &in) {
		return
	}
	if !folderIDWire.MatchString(in.Folder) || commit != in.Confirm ||
		commit && len(in.Review) != 43 || !commit && in.Review != "" {
		problem(w, 400, "invalid_input")
		return
	}
	deadline := time.Now().Add(55 * time.Second)
	controller := http.NewResponseController(w)
	_ = controller.SetWriteDeadline(deadline.Add(time.Second))
	defer controller.SetWriteDeadline(time.Time{})
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	var proof core.OneDriveFillSourceProof
	var data []onedrive.FillSourceFile
	e := retryDropboxLocalSnapshot(ctx, func() error {
		var err error
		proof, data, err = s.gateway.SnapshotOneDriveFillSource(ctx, p, in.Folder)
		return err
	})
	defer func() {
		for _, item := range data {
			clear(item.Data)
		}
	}()
	if e != nil {
		s.regionalAfterProvider(w, r, p, e)
		return
	}
	items := make([]cloudstorage.BaiduCompareFile, 0, len(data))
	for _, item := range data {
		items = append(items, cloudstorage.BaiduCompareFile{Name: item.Name, Data: item.Data})
	}
	check := func(ctx context.Context) error {
		if s.runningBuildAuthority(r, p) != http.StatusOK {
			return cloudstorage.ErrScope
		}
		return retryDropboxLocalSnapshot(ctx, func() error { return s.gateway.VerifyOneDriveFillSource(ctx, p, proof) })
	}
	if commit {
		result, e := source.CommitBaiduFill(ctx, p.Session, in.Folder, proof.Name(), in.Review, items, check)
		if s.regionalAfterProvider(w, r, p, e) {
			write(w, 200, result)
		}
	} else {
		preview, e := source.PrepareBaiduFill(ctx, p.Session, in.Folder, proof.Name(), items, check)
		if s.regionalAfterProvider(w, r, p, e) {
			write(w, 200, preview)
		}
	}
}
