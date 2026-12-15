package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
)

type regionalBaiduPairSource interface {
	BaiduPair(context.Context, string, string, string, cloudstorage.BaiduPairWork) (cloudstorage.BaiduPairView, error)
}

type baiduPairReadBuffer struct {
	bytes.Buffer
	max int
}

func (b *baiduPairReadBuffer) Write(p []byte) (int, error) {
	if len(p) > b.max-b.Len() {
		return 0, io.ErrShortWrite
	}
	return b.Buffer.Write(p)
}

func (s *Server) regionalBaiduPair(w http.ResponseWriter, r *http.Request, p core.Principal, c regionalStorageProvider, commit bool) {
	source, ok := c.(regionalBaiduPairSource)
	st := c.Status(p.Session)
	if !ok || !st.Directory || !st.BaiduScheduleUpload {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	in, ok := decodeDirectoryPair(w, r, true)
	if !ok {
		return
	}
	s.serveDirectoryPair(w, r, p, st, commit, false, source.BaiduPair, in)
}

func (s *Server) regionalReference115Pair(w http.ResponseWriter, r *http.Request, p core.Principal, c regionalStorageProvider, commit bool) {
	type source115 interface {
		Reference115Pair(context.Context, string, string, string, cloudstorage.BaiduPairWork) (cloudstorage.BaiduPairView, error)
	}
	source, ok := c.(source115)
	st := c.Status(p.Session)
	if !ok || !st.Reference115Write || !st.Connected {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	s.regionalDirectoryPair(w, r, p, st, commit, false, source.Reference115Pair)
}
func (s *Server) regionalAlipanPair(w http.ResponseWriter, r *http.Request, p core.Principal, c regionalStorageProvider, commit bool) {
	type source interface {
		AlipanPair(context.Context, string, string, string, cloudstorage.BaiduPairWork) (cloudstorage.BaiduPairView, error)
	}
	up, ok := c.(source)
	st := c.Status(p.Session)
	if !ok || !st.AlipanWrite || !st.Connected {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	s.regionalDirectoryPair(w, r, p, st, commit, true, up.AlipanPair)
}

type directoryPairInput struct {
	Local   cloudBatchTarget `json:"local"`
	Remote  string           `json:"remote"`
	Review  string           `json:"review,omitempty"`
	Confirm bool             `json:"confirm"`
	Grant   *string          `json:"grant,omitempty"`
}

func decodeDirectoryPair(w http.ResponseWriter, r *http.Request, baidu bool) (directoryPairInput, bool) {
	var in directoryPairInput
	if !decodeFrontendTLS(w, r, &in) {
		return directoryPairInput{}, false
	}
	// Only omission preserves legacy admission. Null, empty, duplicate and
	// non-Baidu grant fields must never silently become an unpinned request.
	if in.Grant != nil && (!baidu || len(*in.Grant) != 43) {
		problem(w, 400, "invalid_input")
		return directoryPairInput{}, false
	}
	return in, true
}

type directoryPairAction func(context.Context, string, string, string, cloudstorage.BaiduPairWork) (cloudstorage.BaiduPairView, error)

func (s *Server) regionalDirectoryPair(w http.ResponseWriter, r *http.Request, p core.Principal, st cloudstorage.BrowserStatus, commit, allowSelection bool, action directoryPairAction) {
	in, ok := decodeDirectoryPair(w, r, false)
	if !ok {
		return
	}
	s.serveDirectoryPair(w, r, p, st, commit, allowSelection, action, in)
}

func (s *Server) serveDirectoryPair(w http.ResponseWriter, r *http.Request, p core.Principal, st cloudstorage.BrowserStatus, commit, allowSelection bool, action directoryPairAction, in directoryPairInput) {
	if in.Confirm != commit || !folderIDWire.MatchString(in.Local.Parent) || in.Local.Revision == 0 || (!allowSelection && in.Remote != st.Folder) ||
		(commit && len(in.Review) != 43) || (!commit && in.Review != "") {
		problem(w, 400, "invalid_input")
		return
	}
	deadline := time.Now().Add(75 * time.Second)
	writer := http.NewResponseController(w)
	_ = writer.SetWriteDeadline(deadline.Add(time.Second))
	defer writer.SetWriteDeadline(time.Time{})
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	work, e := s.buildBaiduPairWork(ctx, p, in.Local, nil, func() bool { return s.runningBuildAuthority(r, p) == http.StatusOK })
	if e != nil {
		s.regionalAfterProvider(w, r, p, e)
		return
	}
	if in.Grant != nil {
		work.ExpectedGrant = *in.Grant
	}
	result, e := action(ctx, p.Session, in.Remote, in.Review, work)
	if result.Stopped && commit {
		// Keep verified earlier writes visible after a provider failure. This
		// intentionally does not waive the authenticated owner response gate.
		e = nil
	}
	if s.regionalAfterProvider(w, r, p, e) {
		write(w, http.StatusOK, result)
	}
}

type baiduPairFolderBinding struct {
	name, parent          string
	waitForLocalAdmission bool
	media                 *baiduPairPlacement
}

// A scheduled Alipan round can briefly contend with a foreground folder
// read. Wait only for admission, never rerun an action that might have
// written. The original context and separate active check still apply.
func pairFolderAdmission(ctx context.Context, wait bool, attempt func() (entered bool, err error)) error {
	until := time.Now().Add(time.Second)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		entered, err := attempt()
		var local *fb.Error
		if !wait || entered || !errors.As(err, &local) || local.Code != "files_busy" || !time.Now().Before(until) {
			return err
		}
		timer := time.NewTimer(min(20*time.Millisecond, time.Until(until)))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (s *Server) buildBaiduPairWork(ctx context.Context, p core.Principal, target cloudBatchTarget, binding *baiduPairFolderBinding, active func() bool) (cloudstorage.BaiduPairWork, error) {
	localItems := map[string]fb.Item{}
	withCurrent := func(call context.Context, fn func(*fb.FolderMedia, fb.Access, fb.FolderListing) error) error {
		wait := binding != nil && binding.waitForLocalAdmission
		return pairFolderAdmission(call, wait, func() (bool, error) {
			if !active() || call.Err() != nil {
				return false, cloudstorage.ErrScope
			}
			entered := false
			err := s.gateway.WithEnrolledFolderMedia(call, p, func(v *fb.FolderMedia, a fb.Access) error {
				entered = true
				if binding != nil && binding.media != nil {
					expected := *binding.media
					if err := expected.observeBaidu(s.gateway.BaiduScheduleScope(a)); err != nil {
						return err
					}
				}
				var current fb.FolderListing
				var e error
				if target.Revision == 0 && binding != nil {
					current, e = v.List(a, target.Parent)
					if e == nil {
						if current.Current.Name != binding.name || current.Current.Parent != binding.parent {
							return &fb.Error{Code: "files_conflict"}
						}
						target = cloudBatchTarget{Parent: target.Parent, Revision: current.Current.Revision, Version: current.Version, Generation: current.Generation}
					}
				} else {
					current, e = loadCloudBatchTarget(v, a, target)
				}
				if e != nil {
					return e
				}
				return fn(v, a, current)
			})
			return entered, err
		})
	}
	work := cloudstorage.BaiduPairWork{
		Active:         active,
		ValidateImport: func(name string) bool { return fb.ValidateName(name) == nil },
	}
	e := withCurrent(ctx, func(_ *fb.FolderMedia, _ fb.Access, f fb.FolderListing) error {
		work.Local = f.Current.Name
		for _, item := range f.Items {
			localItems[item.Name] = item
			work.Roster = append(work.Roster, cloudstorage.BaiduPairLocal{Name: item.Name, SHA256: item.SHA256, Bytes: int(item.Bytes)})
		}
		for _, item := range f.Children {
			work.Roster = append(work.Roster, cloudstorage.BaiduPairLocal{Name: item.Name, Protected: true})
		}
		for _, item := range f.Trash {
			work.Roster = append(work.Roster, cloudstorage.BaiduPairLocal{Name: item.Name, Protected: true})
		}
		return nil
	})
	if e != nil {
		return cloudstorage.BaiduPairWork{}, e
	}
	data, _ := json.Marshal(target)
	work.Binding = string(data)
	work.Check = func(call context.Context) error {
		return withCurrent(call, func(_ *fb.FolderMedia, a fb.Access, _ fb.FolderListing) error { return a.Check() })
	}
	work.Read = func(call context.Context, want cloudstorage.BaiduPairLocal) ([]byte, error) {
		item, ok := localItems[want.Name]
		if !ok || item.Trashed || item.SHA256 != want.SHA256 || item.Bytes != int64(want.Bytes) {
			return nil, cloudstorage.ErrInvalid
		}
		buffer := &baiduPairReadBuffer{max: want.Bytes}
		e := withCurrent(call, func(v *fb.FolderMedia, a fb.Access, _ fb.FolderListing) error {
			d, e := v.PrepareReadFile(a, target.Parent, fb.DownloadRequest{FileID: item.ID, Revision: item.Revision, SHA256: item.SHA256})
			if e != nil {
				return e
			}
			n, e := d.WriteTo(buffer)
			closeErr := d.Close()
			if e != nil || closeErr != nil || n != item.Bytes || a.Check() != nil || call.Err() != nil {
				return cloudstorage.ErrIncomplete
			}
			return nil
		})
		if e != nil {
			clear(buffer.Bytes())
			return nil, e
		}
		return buffer.Bytes(), nil
	}
	work.Save = func(call context.Context, f cloudstorage.Download) (string, error) {
		state := "not-started"
		e := withCurrent(call, func(v *fb.FolderMedia, a fb.Access, _ fb.FolderListing) error {
			if a.Check() != nil || call.Err() != nil {
				return cloudstorage.ErrScope
			}
			state = "unknown"
			item, e := v.Upload(a, fb.FolderUploadRequest{Parent: target.Parent, ParentRevision: target.Revision, Version: target.Version, Generation: target.Generation, Name: f.Entry.Name}, f.Data)
			if e != nil {
				return e
			}
			if item.Name != f.Entry.Name || item.Bytes != f.Entry.Bytes || item.SHA256 != f.SHA256 {
				return cloudstorage.ErrIncomplete
			}
			state = "verified"
			// Upload has exactly two serialized generation increments (stage and
			// publication), and one each for the namespace and parent revision.
			// A concurrent edit is never adopted as the next expected snapshot.
			target.Revision++
			target.Version++
			target.Generation += 2
			return nil
		})
		return state, e
	}
	return work, nil
}
