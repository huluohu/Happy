package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/onedrive"
	"net/http"
	"time"
)

type oneDriveImportInput struct {
	Source       onedrive.Entry   `json:"source"`
	SourceFolder string           `json:"sourceFolder"`
	Destination  cloudBatchTarget `json:"destination"`
	Confirm      bool             `json:"confirm"`
	Review       string           `json:"review"`
}

func (s *Server) oneDriveImport(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if !s.requireTLS || r.TLS == nil || s.oneDrive == nil {
		problem(w, 404, "onedrive_unavailable")
		return
	}
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.RawPath != "" || r.URL.ForceQuery || len(r.TransferEncoding) > 0 || r.Header.Get("Content-Encoding") != "" || len(r.Trailer) > 0 {
		problem(w, 400, "invalid_input")
		return
	}
	if len(r.Header.Values("X-Happy-Session")) != 1 || !s.trackedSessionMatches(r, p) {
		problem(w, 401, "unauthorized")
		return
	}
	if st := s.runningBuildAuthority(r, p); st != 200 {
		problem(w, st, "cloud_storage_owner_required")
		return
	}
	var in oneDriveImportInput
	if !decodeFrontendTLS(w, r, &in) {
		return
	}
	commit := r.URL.Path == "/api/onedrive/import/commit"
	if commit != in.Confirm || (!commit && in.Review != "") || (commit && len(in.Review) != 43) ||
		!onedrive.ValidImportEntry(in.Source) || fb.ValidateName(in.Source.Name) != nil || !folderIDWire.MatchString(in.Destination.Parent) || in.Destination.Revision == 0 {
		problem(w, 400, "invalid_input")
		return
	}
	if !s.oneDrive.Status(p.Actor, p.Session).Connected {
		problem(w, 409, "onedrive_disconnected")
		return
	}
	raw, _ := json.Marshal(struct {
		Source onedrive.Entry
		Folder string
		Target cloudBatchTarget
	}{in.Source, in.SourceFolder, in.Destination})
	proof := sha256.Sum256(raw)
	deadline := time.Now().Add(68 * time.Second)
	controller := http.NewResponseController(w)
	_ = controller.SetWriteDeadline(deadline)
	defer controller.SetWriteDeadline(time.Time{})
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	var dest string
	var exists bool
	precheck := func(v *fb.FolderMedia, a fb.Access) error {
		current, e := loadCloudBatchTarget(v, a, in.Destination)
		if e != nil {
			return e
		}
		dest = current.Current.Name
		key := fb.NameKey(in.Source.Name)
		for _, row := range current.Items {
			exists = exists || fb.NameKey(row.Name) == key
		}
		for _, row := range current.Trash {
			exists = exists || fb.NameKey(row.Name) == key
		}
		for _, row := range current.Children {
			exists = exists || fb.NameKey(row.Name) == key
		}
		return nil
	}
	if e := s.gateway.WithEnrolledFolderMedia(ctx, p, precheck); e != nil {
		fileInitializationProblem(w, e)
		return
	}
	if exists {
		write(w, 200, map[string]string{"status": "exists", "destination": dest})
		return
	}
	if !commit {
		key, e := s.oneDrive.PrepareFileImport(p.Actor, p.Session, proof)
		if s.regionalAfterProvider(w, r, p, e) {
			write(w, 200, map[string]string{"status": "available", "destination": dest, "review": key})
		}
		return
	}
	var item fb.Item
	var writeErr error
	e := s.oneDrive.WithFileImport(ctx, p.Actor, p.Session, in.Review, proof, in.SourceFolder, in.Source,
		func(call context.Context, file cloudstorage.Download) error {
			if s.runningBuildAuthority(r, p) != 200 || call.Err() != nil {
				return cloudstorage.ErrScope
			}
			writeErr = s.gateway.WithEnrolledFolderMedia(call, p, func(v *fb.FolderMedia, a fb.Access) error {
				if err := precheck(v, a); err != nil {
					return err
				}
				if exists {
					return &fb.Error{Code: "files_conflict"}
				}
				var err error
				item, err = v.Upload(a, fb.FolderUploadRequest{Parent: in.Destination.Parent, Name: in.Source.Name, ParentRevision: in.Destination.Revision, Version: in.Destination.Version, Generation: in.Destination.Generation}, file.Data)
				if err == nil && item.SHA256 != file.SHA256 {
					return cloudstorage.ErrIncomplete
				}
				return err
			})
			return writeErr
		})
	if writeErr != nil {
		fileInitializationProblem(w, writeErr)
		return
	}
	if s.regionalAfterProvider(w, r, p, e) {
		write(w, 200, map[string]string{"status": "stored", "name": item.Name, "sha256": item.SHA256, "destination": dest})
	}
}
