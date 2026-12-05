package server

import (
	"context"
	"net/http"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/onedrive"
)

type regionalBaiduComparator interface {
	CompareBaiduDirectory(context.Context, string, string, []cloudstorage.BaiduCompareFile, func(context.Context) error) (cloudstorage.BaiduCompareResult, error)
}

func (s *Server) regionalBaiduCompare(w http.ResponseWriter, r *http.Request, p core.Principal, c regionalStorageProvider) {
	comparator, ok := c.(regionalBaiduComparator)
	if !ok || !c.Status(p.Session).Connected {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	var in struct {
		Folder string `json:"folder"`
	}
	if !decodeFrontendTLS(w, r, &in) {
		return
	}
	if !folderIDWire.MatchString(in.Folder) {
		problem(w, 400, "invalid_input")
		return
	}
	deadline := time.Now().Add(55 * time.Second)
	controller := http.NewResponseController(w)
	_ = controller.SetWriteDeadline(deadline)
	defer controller.SetWriteDeadline(time.Time{})
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	var proof core.OneDriveFillSourceProof
	var data []onedrive.FillSourceFile
	err := retryDropboxLocalSnapshot(ctx, func() error {
		var e error
		proof, data, e = s.gateway.SnapshotOneDriveFillSource(ctx, p, in.Folder)
		return e
	})
	defer func() {
		for _, item := range data {
			clear(item.Data)
		}
	}()
	if err != nil {
		s.regionalAfterProvider(w, r, p, err)
		return
	}
	items := make([]cloudstorage.BaiduCompareFile, 0, len(data))
	for _, file := range data {
		items = append(items, cloudstorage.BaiduCompareFile{Name: file.Name, Data: file.Data})
	}
	check := func(ctx context.Context) error {
		if s.runningBuildAuthority(r, p) != http.StatusOK {
			return cloudstorage.ErrScope
		}
		return retryDropboxLocalSnapshot(ctx, func() error { return s.gateway.VerifyOneDriveFillSource(ctx, p, proof) })
	}
	result, err := comparator.CompareBaiduDirectory(ctx, p.Session, proof.Name(), items, check)
	if s.regionalAfterProvider(w, r, p, err) {
		write(w, http.StatusOK, result)
	}
}
