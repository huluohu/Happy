package server

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

const folderListPath = "/api/files/folders"
const folderCreatePath = folderListPath + "/create"
const folderMovePath = folderListPath + "/move"
const folderRenamePath = folderListPath + "/rename"
const folderMoveFilePath = folderListPath + "/move-file"
const folderRenameFilePath = folderListPath + "/rename-file"
const folderTrashFilePath = folderListPath + "/trash-file"
const folderRestoreFilePath = folderListPath + "/restore-file"

const folderItemsPath = folderListPath + "/items"
const folderUploadPath = folderListPath + "/upload"
const folderDownloadPath = folderListPath + "/download"
const folderDownloadRangePath = folderListPath + "/download-range"

var folderIDWire = regexp.MustCompile(`^(root|d-[0-9a-f]{32})$`)

func (s *Server) serveEnrolledFolders(w http.ResponseWriter, r *http.Request) {
	refuse := func(status int, code string) { fileServerProblem(w, status, code) }
	if !s.requireTLS || r.TLS == nil {
		refuse(403, "tls_required")
		return
	}
	if r.URL.IsAbs() || r.URL.Host != "" || r.URL.Opaque != "" || r.URL.ForceQuery ||
		r.URL.Fragment != "" || r.URL.RawFragment != "" || r.URL.RawPath != "" || r.URL.EscapedPath() != r.URL.Path {
		refuse(400, "files_invalid")
		return
	}
	if sites := r.Header.Values("Sec-Fetch-Site"); len(sites) > 1 ||
		len(sites) == 1 && sites[0] != "same-origin" && sites[0] != "none" {
		refuse(403, "files_forbidden")
		return
	}
	if r.URL.Path != folderDownloadRangePath &&
		(fileInitHeaderPresent(r.Header, "Range") || fileInitHeaderPresent(r.Header, "If-Range")) {
		refuse(416, "files_range")
		return
	}
	if fileInitHeaderPresent(r.Header, "Content-Encoding") {
		refuse(415, "files_media")
		return
	}
	if fileInitHeaderPresent(r.Header, "Trailer") || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 {
		refuse(400, "files_invalid")
		return
	}
	p, ok := s.filePrincipal(r)
	if !ok {
		refuse(401, "unauthorized")
		return
	}
	if p.Role != "owner" || p.Scoped || p.IdentityEpoch == "" {
		refuse(403, "files_forbidden")
		return
	}
	if s.dsm != nil && strings.HasPrefix(r.URL.Path, dsmReadbackPath) {
		s.serveDSMReadback(w, r, p)
		return
	}
	switch r.URL.Path {
	case mountedMediaPreviewPath, mountedMediaWritePath, mountedMediaCancelPath:
		s.serveMountedMediaIntake(w, r, p)
		return
	}
	if r.URL.Path == folderResumePath {
		s.serveFolderResume(w, r, p)
		return
	}
	var parent string
	var create fb.FolderCreateRequest
	var move fb.FolderMoveRequest
	var rename fb.FolderRenameRequest
	var moveFile fb.FolderFileMoveRequest
	var renameFile fb.FolderFileRenameRequest
	var trashFile fb.FolderFileTrashRequest
	var upload fb.FolderUploadRequest
	var fileBody io.ReadCloser
	var download fb.FolderDownloadRequest
	var selection *folderRangeRequest
	status := http.StatusOK
	limit := fb.ControlTimeout
	if (r.URL.Path == folderUploadPath || r.URL.Path == folderDownloadPath) && r.Method == http.MethodPost || r.URL.Path == folderDownloadRangePath && r.Method == http.MethodGet {
		limit = fb.TransferTimeout
	}
	bound := time.Now().Add(limit)
	if d, ok := r.Context().Deadline(); ok && d.Before(bound) {
		bound = d
	}
	ctx, cancel := context.WithDeadline(r.Context(), bound)
	defer cancel()
	switch r.URL.Path {
	case folderListPath, folderItemsPath:
		if r.Method != http.MethodGet {
			refuse(405, "files_method")
			return
		}
		parent, ok = strings.CutPrefix(r.URL.RawQuery, "parent=")
		if !ok || !folderIDWire.MatchString(parent) || r.ContentLength != 0 {
			refuse(400, "files_invalid")
			return
		}
	case folderDownloadRangePath:
		if r.Method != http.MethodGet {
			refuse(405, "files_method")
			return
		}
		metadata, request, valid := parseFolderRangeRequest(r)
		if !valid {
			refuse(400, "files_invalid")
			return
		}
		download, selection = metadata, &request
	case folderUploadPath:
		if r.Method != http.MethodPost {
			refuse(405, "files_method")
			return
		}
		if r.URL.RawQuery != "" || r.Body == nil || r.ContentLength < 0 {
			refuse(400, "files_invalid")
			return
		}
		if r.ContentLength > fb.MaxFolderUploadBytes {
			refuse(413, "files_size")
			return
		}
		if media := r.Header.Values("Content-Type"); len(media) != 1 || media[0] != "application/octet-stream" {
			refuse(415, "files_media")
			return
		}
		head := r.Header.Values("X-Happy-Folder-Upload")
		if len(head) != 1 || len(head[0]) > base64.RawURLEncoding.EncodedLen(fb.MaxRequestBytes) {
			refuse(400, "files_invalid")
			return
		}
		raw, err := base64.RawURLEncoding.DecodeString(head[0])
		if err != nil || base64.RawURLEncoding.EncodeToString(raw) != head[0] || fb.DecodeExact(raw, &upload) != nil {
			refuse(400, "files_invalid")
			return
		}
		controller := http.NewResponseController(w)
		_ = controller.SetReadDeadline(bound)
		_ = controller.SetWriteDeadline(bound)
		fileBody = folderUploadBody{ReadCloser: http.MaxBytesReader(w, r.Body, fb.MaxFolderUploadBytes), controller: controller}
		status = http.StatusCreated
	case folderCreatePath, folderMovePath, folderRenamePath, folderMoveFilePath, folderRenameFilePath, folderTrashFilePath, folderRestoreFilePath, folderDownloadPath:
		if r.Method != http.MethodPost {
			refuse(405, "files_method")
			return
		}
		if r.URL.RawQuery != "" || r.Body == nil || r.ContentLength <= 0 {
			refuse(400, "files_invalid")
			return
		}
		if r.ContentLength > fb.MaxRequestBytes {
			refuse(413, "files_size")
			return
		}
		if media := r.Header.Values("Content-Type"); len(media) != 1 || !fileInitializeMedia.MatchString(media[0]) {
			refuse(415, "files_media")
			return
		}
		controller := http.NewResponseController(w)
		readBound := time.Now().Add(fb.ControlTimeout)
		if bound.Before(readBound) {
			readBound = bound
		}
		_ = controller.SetReadDeadline(readBound)
		if r.URL.Path == folderDownloadPath {
			_ = controller.SetWriteDeadline(bound)
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, fb.MaxRequestBytes))
		var request any = &move
		if r.URL.Path == folderCreatePath {
			request = &create
			status = http.StatusCreated
		} else if r.URL.Path == folderDownloadPath {
			request = &download
		} else if r.URL.Path == folderRenamePath {
			request = &rename
		} else if r.URL.Path == folderMoveFilePath {
			request = &moveFile
		} else if r.URL.Path == folderRenameFilePath {
			request = &renameFile
		} else if r.URL.Path == folderTrashFilePath || r.URL.Path == folderRestoreFilePath {
			request = &trashFile
		}
		if err != nil || ctx.Err() != nil || fb.DecodeExact(body, request) != nil {
			refuse(400, "files_invalid")
			return
		}
	default:
		refuse(404, "files_not_found")
		return
	}

	sameSession := func() bool {
		current, live := s.filePrincipal(r)
		return live && current.Actor == p.Actor && current.Session == p.Session &&
			current.AuthVersion == p.AuthVersion && current.IdentityEpoch == p.IdentityEpoch &&
			current.Role == "owner" && !current.Scoped
	}
	var result any
	var observation string
	startedDownload := false
	err := s.gateway.WithEnrolledFolderMedia(ctx, p, func(volume *fb.FolderMedia, access fb.Access) error {
		if !sameSession() {
			return &fb.Error{Code: "files_forbidden"}
		}
		var err error
		switch r.URL.Path {
		case folderCreatePath:
			result, err = volume.Create(access, create)
		case folderMovePath:
			result, err = volume.Move(access, move)
		case folderRenamePath:
			result, err = volume.Rename(access, rename)
		case folderMoveFilePath:
			result, err = volume.MoveFile(access, moveFile)
		case folderRenameFilePath:
			result, err = volume.RenameFile(access, renameFile)
		case folderTrashFilePath, folderRestoreFilePath:
			result, err = volume.SetFileTrashed(access, trashFile, r.URL.Path == folderTrashFilePath)
		case folderItemsPath:
			result, err = volume.Files(access, parent)
		case folderUploadPath:
			result, err = volume.UploadStream(access, upload, fileBody, r.ContentLength)
		case folderDownloadPath, folderDownloadRangePath:
			return streamFolderDownload(ctx, bound, w, volume, access, download, selection, &startedDownload)
		default:
			result, err = volume.List(access, parent)
			if source, ok := access.(interface{ FolderObservation() string }); ok && err == nil {
				observation = source.FolderObservation()
			}
		}
		if err == nil && (ctx.Err() != nil || access.Check() != nil) {
			return &fb.Error{Code: "files_storage_uncertain"}
		}
		return err
	})
	if startedDownload {
		if err != nil || !sameSession() || ctx.Err() != nil {
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now())
			panic(http.ErrAbortHandler)
		}
		return
	}
	if !sameSession() {
		refuse(401, "unauthorized")
		return
	}
	if err != nil {
		fileInitializationProblem(w, err)
		return
	}
	if ctx.Err() != nil {
		refuse(503, "files_storage_uncertain")
		return
	}
	if observation != "" {
		w.Header().Set("X-Happy-Folder-Observation", observation)
	}
	fileServerJSON(w, status, result)
}

// Interrupt a blocked network read on idle expiry or session revocation,
// before Close tries to drain anything from the connection.
type folderUploadBody struct {
	io.ReadCloser
	controller *http.ResponseController
}

func (b folderUploadBody) Close() error {
	_ = b.controller.SetReadDeadline(time.Now())
	return b.ReadCloser.Close()
}

// Prepare under the gateway lease before sending headers. The writer never
// emits JSON after starting a binary stream: callers abort an incomplete body.
func streamFolderDownload(ctx context.Context, bound time.Time, w http.ResponseWriter, volume *fb.FolderMedia, access fb.Access, input fb.FolderDownloadRequest, selection *folderRangeRequest, started *bool) (err error) {
	stream, err := volume.PrepareReadFile(access, input.Parent, input.ItemRequest())
	if err != nil {
		return err
	}
	defer func() {
		if e := stream.Close(); err == nil {
			err = e
		}
	}()
	if ctx.Err() != nil || access.Check() != nil {
		return &fb.Error{Code: "files_forbidden"}
	}
	item := stream.Item()
	window := folderRange{end: item.Bytes}
	if selection != nil {
		etag := folderETag(input.Parent, item)
		var valid bool
		window, valid = selectFolderRange(selection.rangeValue, selection.ifRange, etag, item.Bytes)
		w.Header().Set("Accept-Ranges", "bytes")
		if !valid {
			w.Header().Set("Content-Range", "bytes */"+strconv.FormatInt(item.Bytes, 10))
			return &fb.Error{Code: "files_range"}
		}
		w.Header().Set("ETag", etag)
	} else {
		// Preserve the POST envelope (no standard ETag or Content-Range).
		// The private tag binds a later explicit byte-range GET.
		w.Header().Set("X-Happy-Folder-Validator", folderETag(input.Parent, item))
	}
	writer := &folderDownloadWriter{w: w, rc: http.NewResponseController(w), bound: bound}
	if err := writer.arm(); err != nil {
		return &fb.Error{Code: "files_storage_unavailable"}
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="happy-download.bin"`)
	w.Header().Set("Content-Length", strconv.FormatInt(window.end-window.start, 10))
	status := http.StatusOK
	if window.partial {
		status = http.StatusPartialContent
		w.Header().Set("Content-Range", window.header(item.Bytes))
	}
	*started = true
	w.WriteHeader(status)
	if window.partial {
		_, err = stream.WriteRangeTo(writer, window.start, window.end)
	} else {
		_, err = stream.WriteTo(writer)
	}
	if err != nil {
		return err
	}
	if access.Check() != nil || ctx.Err() != nil {
		return &fb.Error{Code: "files_forbidden"}
	}
	return nil
}

type folderDownloadWriter struct {
	w      http.ResponseWriter
	rc     *http.ResponseController
	bound  time.Time
	mu     sync.Mutex
	closed bool
}

func (w *folderDownloadWriter) arm() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return io.ErrClosedPipe
	}
	idle := time.Now().Add(fb.IdleTimeout)
	if w.bound.Before(idle) {
		idle = w.bound
	}
	return w.rc.SetWriteDeadline(idle)
}

func (w *folderDownloadWriter) Write(p []byte) (int, error) {
	if err := w.arm(); err != nil {
		return 0, err
	}
	n, err := w.w.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = w.rc.Flush()
	}
	return n, err
}

func (w *folderDownloadWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	return w.rc.SetWriteDeadline(time.Now())
}
