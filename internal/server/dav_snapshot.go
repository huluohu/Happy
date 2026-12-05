package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"happy.local/happy/internal/davsource"
)

var errDAVSnapshotSourceChanged = errors.New("dav_source_changed")
var errDAVSnapshotFileAccess = errors.New("files_forbidden")

func (s *Server) serveDAVSnapshot(parent context.Context, w http.ResponseWriter, r *http.Request, cfg *davFilesSource, alive func() bool) {
	var in struct {
		Folder []string        `json:"folder"`
		Tree   json.RawMessage `json:"tree"`
	}
	if !decodeDAVObject(w, r, &in, 8<<10, map[string]bool{"folder": true, "tree": true}) {
		return
	}
	tree := string(in.Tree) == "true"
	if in.Tree != nil && !tree {
		fileServerProblem(w, 400, "dav_source_input")
		return
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	problem := func(err error) {
		switch err {
		case errDAVSnapshotSourceChanged:
			fileServerProblem(w, 409, "dav_source_changed")
		case errDAVSnapshotFileAccess:
			fileServerProblem(w, 403, "files_forbidden")
		case davsource.ErrSnapshotIneligible:
			fileServerProblem(w, 422, "dav_source_snapshot_ineligible")
		default:
			davFilesProblem(w, err)
		}
	}
	credential, err := cfg.credentialsForRead()
	if err != nil {
		problem(err)
		return
	}
	check := func() error {
		if s.davFiles.Load() != cfg || cfg.ctx.Err() != nil {
			return errDAVSnapshotSourceChanged
		}
		if !alive() {
			return errDAVSnapshotFileAccess
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if cfg.credentialDirectory != nil {
			next, err := cfg.credentialsForRead()
			if err != nil || !credential.Matches(next) {
				return davsource.ErrAccessDenied
			}
		}
		// A proof read may have overlapped a retirement of either authority.
		if s.davFiles.Load() != cfg || cfg.ctx.Err() != nil {
			return errDAVSnapshotSourceChanged
		}
		if !alive() {
			return errDAVSnapshotFileAccess
		}
		return ctx.Err()
	}
	path := func(nested []string) []string { return append(slices.Clone(in.Folder), nested...) }
	listAt := func(ctx context.Context, nested []string) ([]davsource.Entry, error) {
		return davsource.ListNativeFolderWithETags(ctx, cfg.endpoint, path(nested), cfg.ca, credential, cfg.privateLAN, cfg.privateIP)
	}
	readAt := func(ctx context.Context, nested []string, file davsource.Entry, limit int64, out io.Writer) error {
		return davsource.StageNativeFolderChildVersion(ctx, cfg.endpoint, path(nested), file.Name, cfg.ca, credential, file.ETag, limit, out, cfg.privateLAN, cfg.privateIP)
	}
	// The existing per-source slot bounds simultaneous staging. Send no ZIP
	// headers or bytes until the complete, rechecked archive is available.
	var archive bytes.Buffer
	filename := "happy-webdav.zip"
	folderName := strings.Join(in.Folder, "/")
	if tree {
		filename = "happy-webdav-tree.zip"
		_, _, _, err = davsource.StageTreeSnapshot(ctx, &archive, cfg.id, folderName, check, listAt, readAt)
	} else {
		_, _, _, err = davsource.StageSnapshot(ctx, &archive, cfg.id, folderName, check,
			func(ctx context.Context) ([]davsource.Entry, error) { return listAt(ctx, nil) },
			func(ctx context.Context, e davsource.Entry, limit int64, w io.Writer) error {
				return readAt(ctx, nil, e, limit, w)
			})
	}
	if current := check(); current != nil {
		problem(current)
		return
	}
	if err != nil {
		problem(err)
		return
	}
	if int64(archive.Len()) > davsource.SnapshotArchiveLimit {
		problem(davsource.ErrSize)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(archive.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(archive.Bytes())
}
