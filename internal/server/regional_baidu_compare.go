package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/onedrive"
)

type regionalBaiduComparator interface {
	CompareBaiduDirectory(context.Context, string, string, string, []cloudstorage.BaiduCompareFile, func(context.Context) error) (cloudstorage.BaiduCompareResult, error)
}

func (s *Server) regionalBaiduCompare(w http.ResponseWriter, r *http.Request, p core.Principal, c regionalStorageProvider) {
	comparator, ok := c.(regionalBaiduComparator)
	state := c.Status(p.Session)
	if !ok || !state.Connected {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	var in struct {
		Folder string  `json:"folder"`
		Grant  *string `json:"grant,omitempty"`
	}
	if !decodeFrontendTLS(w, r, &in) {
		return
	}
	if !folderIDWire.MatchString(in.Folder) || (!state.Directory && in.Grant != nil) {
		problem(w, 400, "invalid_input")
		return
	}
	// A folder path is not a lease. Refuse stale directory reviews before
	// reading local bytes, even if a new consent chose the same path.
	grant := ""
	if state.Directory {
		if in.Grant == nil || len(*in.Grant) != 43 || *in.Grant != state.BaiduGrantID {
			problem(w, http.StatusPreconditionFailed, "baidu_recovery_grant_unverified")
			return
		}
		grant = *in.Grant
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
	result, err := comparator.CompareBaiduDirectory(ctx, p.Session, grant, proof.Name(), items, check)
	if state.Directory && !errors.Is(err, cloudstorage.ErrBaiduGrant) {
		live := c.Status(p.Session)
		if !live.Connected || !live.Directory || live.Folder != state.Folder || live.BaiduGrantID != grant ||
			errors.Is(err, cloudstorage.ErrBaiduRecoveryGrant) || (err == nil && result.Destination != state.Folder) {
			if s.regionalAfterProvider(w, r, p, nil) {
				problem(w, http.StatusPreconditionFailed, "baidu_recovery_grant_unverified")
			}
			return
		}
	}
	if s.regionalAfterProvider(w, r, p, err) {
		write(w, http.StatusOK, result)
	}
}
