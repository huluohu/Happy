package server

import (
	"context"
	"net/http"
	"time"

	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
)

type mountedMediaPreviewResult struct {
	mountedMediaReview
	Destination fb.FolderRecord `json:"destination"`
}

func (s *Server) serveMountedMediaIntake(w http.ResponseWriter, r *http.Request, p core.Principal) {
	id, err := mountedMediaHTTPShape(r, s.origin)
	if err != nil {
		fileInitializationProblem(w, err)
		return
	}
	limit := fb.ControlTimeout
	if r.URL.Path == mountedMediaWritePath {
		limit = fb.TransferTimeout
	}
	bound := time.Now().Add(limit)
	if deadline, ok := r.Context().Deadline(); ok && deadline.Before(bound) {
		bound = deadline
	}
	ctx, cancel := context.WithDeadline(r.Context(), bound)
	defer cancel()
	rc := http.NewResponseController(w)
	sameSession := func() bool {
		current, ok := s.filePrincipal(r)
		return ok && current.Actor == p.Actor && current.Session == p.Session &&
			current.AuthVersion == p.AuthVersion && current.IdentityEpoch == p.IdentityEpoch &&
			current.Role == "owner" && !current.Scoped
	}
	var input mountedMediaProposal
	if r.URL.Path == mountedMediaPreviewPath {
		_ = rc.SetReadDeadline(bound)
		input, err = readMountedMediaProposal(r.Body, r.ContentLength)
		if err != nil {
			fileInitializationProblem(w, err)
			return
		}
	}
	var result any
	status := http.StatusOK
	err = s.gateway.WithEnrolledFolderMedia(ctx, p, func(volume *fb.FolderMedia, access fb.Access) error {
		if !sameSession() {
			return &fb.Error{Code: "files_forbidden"}
		}
		placement, err := s.gateway.MountedFolderMediaScope(access)
		if err != nil {
			return err
		}
		owner := mountedMediaReviewOwner{actor: p.Actor, epoch: placement.Epoch, session: placement.Session, authVersion: p.AuthVersion, identityVersion: placement.IdentityVersion}
		scope := mountedMediaReviewScope{store: placement.Store, origin: s.origin, mountID: placement.MountID, inode: placement.Inode, deviceMajor: placement.DeviceMajor, deviceMinor: placement.DeviceMinor}
		switch r.URL.Path {
		case mountedMediaPreviewPath:
			destination, err := volume.PreviewMountedMedia(access, input.Upload, input.Bytes, input.SHA256)
			if err != nil {
				return err
			}
			review, err := s.folderMountedMedia.issue(owner, scope, input, time.Now())
			if err != nil {
				return err
			}
			result = mountedMediaPreviewResult{mountedMediaReview: review, Destination: destination}
		case mountedMediaCancelPath:
			if err := s.folderMountedMedia.cancel(owner, scope, id, time.Now()); err != nil {
				return err
			}
			result = struct {
				Cancelled bool `json:"cancelled"`
			}{true}
		case mountedMediaWritePath:
			plan, err := s.folderMountedMedia.consume(owner, scope, id, r.ContentLength, time.Now())
			if err != nil {
				return err
			}
			_ = rc.SetReadDeadline(bound)
			_ = rc.SetWriteDeadline(bound)
			body := folderUploadBody{ReadCloser: http.MaxBytesReader(w, r.Body, plan.Bytes), controller: rc}
			result, err = volume.UploadMountedMediaStream(access, plan.Upload, body, plan.Bytes, plan.SHA256)
			if err != nil {
				return err
			}
			status = http.StatusCreated
		}
		if !sameSession() || ctx.Err() != nil || access.Check() != nil {
			return &fb.Error{Code: "files_storage_uncertain"}
		}
		return nil
	})
	if err != nil {
		fileInitializationProblem(w, err)
		return
	}
	if !sameSession() || ctx.Err() != nil {
		fileInitializationProblem(w, &fb.Error{Code: "files_storage_uncertain"})
		return
	}
	fileServerJSON(w, status, result)
}
