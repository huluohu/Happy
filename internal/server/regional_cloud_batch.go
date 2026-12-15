package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
)

type regionalDropboxImportSource interface {
	PrepareDropboxImport(string, [32]byte) (string, error)
	WithDropboxImport(context.Context, string, string, [32]byte, []cloudstorage.Entry, func(context.Context, []cloudstorage.Download) error) error
}

type regionalGoogleImportSource interface {
	GoogleImportSelection(string, []cloudstorage.Entry) (string, error)
	PrepareGoogleImportReview(string, string, []cloudstorage.Entry, [32]byte) (string, error)
	ConfirmGoogleImportReview(string, []cloudstorage.Entry, [32]byte, string) (string, error)
	WithGoogleImport(context.Context, string, string, []cloudstorage.Entry, func(context.Context, []cloudstorage.Download) error) error
}

type cloudBatchTarget struct {
	Parent     string `json:"parent"`
	Revision   uint64 `json:"parentRevision"`
	Version    uint64 `json:"version"`
	Generation uint64 `json:"generation"`
}
type cloudBatchRow struct {
	Name   string `json:"name"`
	Bytes  int64  `json:"bytes"`
	Status string `json:"status"`
	SHA256 string `json:"sha256,omitempty"`
}
type cloudBatchResult struct {
	Destination      string          `json:"destination"`
	Rows             []cloudBatchRow `json:"rows"`
	Selection        string          `json:"selection,omitempty"`
	LocalObservation string          `json:"localObservation,omitempty"`
}

func loadCloudBatchTarget(v *fb.FolderMedia, a fb.Access, target cloudBatchTarget) (fb.FolderListing, error) {
	current, e := v.List(a, target.Parent)
	if e != nil {
		return current, e
	}
	if current.Current.Revision != target.Revision || current.Version != target.Version || current.Generation != target.Generation {
		return fb.FolderListing{}, &fb.Error{Code: "files_conflict"}
	}
	return current, nil
}
func (s *Server) regionalCloudBatch(w http.ResponseWriter, r *http.Request, p core.Principal, provider string, source regionalStorageProvider, commit bool) {
	baidu, baiduOK := source.(*cloudstorage.BrowserConnection)
	google, googleOK := source.(regionalGoogleImportSource)
	dropbox, dropboxOK := source.(regionalDropboxImportSource)
	if (provider == "baidu" && !baiduOK) || (provider == "google" && !googleOK) || (provider == "dropbox" && !dropboxOK) {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}

	var in struct {
		Selected    []cloudstorage.Entry `json:"selected"`
		Destination cloudBatchTarget     `json:"destination"`
		Confirm     bool                 `json:"confirm"`
		Selection   string               `json:"selection,omitempty"`
	}
	if r.Header.Get("Content-Encoding") != "" || len(r.TransferEncoding) > 0 || len(r.Trailer) > 0 {
		problem(w, 415, "content_type")
		return
	}
	var review cloudstorage.BaiduImportReview
	var observation string
	if provider == "baidu" {
		var wire struct {
			Selected         []cloudstorage.Entry           `json:"selected"`
			Destination      cloudBatchTarget               `json:"destination"`
			Confirm          bool                           `json:"confirm"`
			Selection        string                         `json:"selection,omitempty"`
			Review           cloudstorage.BaiduImportReview `json:"review"`
			LocalObservation string                         `json:"localObservation"`
		}
		if !decodeFrontendTLS(w, r, &wire) {
			return
		}
		in.Selected, in.Destination, in.Confirm, in.Selection = wire.Selected, wire.Destination, wire.Confirm, wire.Selection
		review, observation = wire.Review, wire.LocalObservation
	} else if !decodeFrontendTLS(w, r, &in) {
		return
	}
	if commit != in.Confirm || !folderIDWire.MatchString(in.Destination.Parent) || in.Destination.Revision == 0 ||
		(provider == "baidu" && ((!commit && in.Selection != "") || cloudstorage.ValidateBaiduBatch(in.Selected) != nil)) ||
		(provider == "google" && (commit != (len(in.Selection) == 43) || (!commit && in.Selection != "") || cloudstorage.ValidateGoogleImport(in.Selected) != nil)) ||
		(provider == "dropbox" && (commit != (len(in.Selection) == 43) || (!commit && in.Selection != "") || cloudstorage.ValidateDropboxImport(in.Selected) != nil)) {
		problem(w, 400, "invalid_input")
		return
	}
	names := map[string]int{}
	for _, f := range in.Selected {
		key := fb.NameKey(f.Name)
		if fb.ValidateName(f.Name) != nil || (provider == "baidu" && names[key] != 0) {
			problem(w, 400, "invalid_input")
			return
		}
		names[key]++
	}
	changed := func() { problem(w, http.StatusPreconditionFailed, "baidu_import_review_changed") }
	var original *cloudstorage.ReviewedBaiduImport
	var batch *cloudstorage.ReviewedBaiduBatch
	var proof [32]byte
	if provider == "baidu" {
		var err error
		original, err = baidu.BindBaiduImport(p.Session, review)
		if err != nil || len(observation) != 64 {
			changed()
			return
		}
		wire, _ := json.Marshal([]any{review, observation, in.Destination, in.Selected})
		proof = sha256.Sum256(wire)
		if commit {
			batch, err = original.ClaimBatch(in.Selection, proof)
			if err != nil {
				changed()
				return
			}
		}
	} else if !source.Status(p.Session).Connected {
		problem(w, 409, "cloud_storage_operation_refused")
		return
	}
	var scope string
	if provider == "google" || provider == "dropbox" {
		wire, _ := json.Marshal(struct {
			Selected    []cloudstorage.Entry
			Destination cloudBatchTarget
		}{in.Selected, in.Destination})
		proof = sha256.Sum256(wire)
	}
	if provider == "google" {
		var e error
		if commit {
			scope, e = google.ConfirmGoogleImportReview(p.Session, in.Selected, proof, in.Selection)
		} else {
			scope, e = google.GoogleImportSelection(p.Session, in.Selected)
		}
		if e != nil {
			problem(w, 409, "cloud_storage_operation_refused")
			return
		}
	}
	deadline := time.Now().Add(75 * time.Second)
	writer := http.NewResponseController(w)
	_ = writer.SetWriteDeadline(deadline)
	defer writer.SetWriteDeadline(time.Time{})
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	out := cloudBatchResult{Rows: make([]cloudBatchRow, len(in.Selected)), LocalObservation: observation}
	load := func(v *fb.FolderMedia, a fb.Access) (fb.FolderListing, error) {
		if original != nil && !sameBaiduListing(a, observation) {
			return fb.FolderListing{}, errBaiduListingChanged
		}
		return loadCloudBatchTarget(v, a, in.Destination)
	}
	var missing []cloudstorage.Entry
	var destinations []int
	e := s.gateway.WithEnrolledFolderMedia(ctx, p, func(v *fb.FolderMedia, a fb.Access) error {
		current, e := load(v, a)
		if e != nil {
			return e
		}
		out.Destination = current.Current.Name
		exists := map[string]bool{}
		for _, item := range current.Items {
			exists[fb.NameKey(item.Name)] = true
		}
		for _, item := range current.Trash {
			exists[fb.NameKey(item.Name)] = true
		}
		for _, item := range current.Children {
			exists[fb.NameKey(item.Name)] = true
		}
		for i, f := range in.Selected {
			row := cloudBatchRow{Name: f.Name, Bytes: f.Bytes, Status: "available"}
			if provider != "baidu" && names[fb.NameKey(f.Name)] > 1 {
				row.Status = "source-conflict"
			} else if exists[fb.NameKey(f.Name)] {
				row.Status = "exists"
			} else {
				missing = append(missing, f)
				destinations = append(destinations, i)
			}
			out.Rows[i] = row
		}
		return nil
	})
	if errors.Is(e, errBaiduListingChanged) {
		changed()
		return
	}
	if e != nil {
		fileInitializationProblem(w, e)
		return
	}
	if original != nil {
		if !commit {
			out.Selection, e = original.PrepareBatch(proof)
			if e != nil {
				if errors.Is(e, cloudstorage.ErrScope) {
					changed()
					return
				}
				s.regionalAfterProvider(w, r, p, e)
				return
			}
		} else {
			out.Selection = in.Selection
		}
	}
	// Preview and entirely occupied repeats never ask Baidu for even metadata.
	if !commit || len(missing) == 0 {
		if provider == "google" && !commit && len(missing) > 0 {
			out.Selection, e = google.PrepareGoogleImportReview(p.Session, scope, in.Selected, proof)
			if !s.regionalAfterProvider(w, r, p, e) {
				return
			}
		}
		if provider == "dropbox" {
			if !commit && len(missing) > 0 {
				out.Selection, e = dropbox.PrepareDropboxImport(p.Session, proof)
			} else if commit {
				e = dropbox.WithDropboxImport(ctx, p.Session, in.Selection, proof, nil, func(context.Context, []cloudstorage.Download) error { return nil })
			}
			if !s.regionalAfterProvider(w, r, p, e) {
				return
			}
		}
		write(w, 200, out)
		return
	}
	var localErr error
	var publish cloudstorage.BaiduImportPublish
	save := func(call context.Context, files []cloudstorage.Download) error {
		if s.runningBuildAuthority(r, p) != 200 || call.Err() != nil {
			return cloudstorage.ErrScope
		}
		for _, i := range destinations {
			out.Rows[i].Status = "not-run"
		}
		localErr = s.gateway.WithEnrolledFolderMedia(call, p, func(v *fb.FolderMedia, a fb.Access) error {
			expected, e := load(v, a)
			if e != nil {
				return e
			}
			for i, f := range files {
				row := &out.Rows[destinations[i]]
				if call.Err() != nil || a.Check() != nil {
					break
				}
				if f.Entry.ID == "" {
					row.Status = "source-unavailable"
					continue
				}
				req := fb.FolderUploadRequest{
					Parent: in.Destination.Parent, Name: row.Name, ParentRevision: expected.Current.Revision, Version: expected.Version, Generation: expected.Generation,
				}
				var item fb.Item
				if batch != nil {
					item, e = v.UploadGuarded(a, req, f.Data, f.SHA256, publish)
				} else {
					item, e = v.Upload(a, req, f.Data)
				}
				if e != nil {
					// Never guess that an interrupted filesystem operation did not commit.
					row.Status = "check-destination"
					break
				}
				if item.SHA256 != f.SHA256 {
					row.Status = "check-destination"
					break
				}
				row.Status = "stored"
				row.SHA256 = item.SHA256
				var probe error
				expected, probe = v.List(a, in.Destination.Parent)
				if probe != nil {
					break
				}
			}
			return nil
		})
		return localErr
	}
	if provider == "google" {
		e = google.WithGoogleImport(ctx, p.Session, scope, missing, save)
	} else if provider == "dropbox" {
		e = dropbox.WithDropboxImport(ctx, p.Session, in.Selection, proof, missing, save)
	} else {
		e = batch.Read(ctx, missing, func(call context.Context, files []cloudstorage.Download, guard cloudstorage.BaiduImportPublish) error {
			publish = guard
			return save(call, files)
		})
	}
	if errors.Is(localErr, errBaiduListingChanged) {
		changed()
		return
	}
	if localErr != nil {
		fileInitializationProblem(w, localErr)
		return
	}
	if !s.regionalAfterProvider(w, r, p, e) {
		return
	}
	write(w, 200, out)
}
