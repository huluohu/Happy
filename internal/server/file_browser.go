package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
)

// File routes have a single outer non-waiting control budget, including the
// initializer. Long-running payload routes do not consume those eight control slots.
func (s *Server) serveFiles(w http.ResponseWriter, r *http.Request) {
	fileResponseHeaders(w)
	payload := r.URL.Path == "/api/files/stages/body" || r.URL.Path == "/api/files/download" || r.URL.Path == mountedMediaWritePath
	if !payload {
		select {
		case s.fileControls <- struct{}{}:
			defer func() { <-s.fileControls }()
		default:
			fileServerProblem(w, 429, "files_busy")
			return
		}
	}
	if r.Host != s.host {
		fileServerProblem(w, 403, "host_denied")
		return
	}
	if r.Method != "GET" && (len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != s.origin) {
		fileServerProblem(w, 403, "origin_denied")
		return
	}
	if r.URL.Path == davRegistryPath || r.URL.Path == davRegistryPreviewPath || r.URL.Path == davRegistryCommitPath || davCatalogRoute(r.URL.Path) {
		s.serveDAVRegistry(w, r)
		return
	}
	if r.URL.Path == davRestorePath {
		s.serveDAVRestore(w, r)
		return
	}
	if r.URL.Path == davRecoveryPath {
		s.serveDAVRecovery(w, r)
		return
	}
	if r.URL.Path == davWriteDeletePath {
		s.serveDAVDelete(w, r)
		return
	}
	if r.URL.Path == davWriteRenamePath {
		s.serveDAVRename(w, r)
		return
	}
	if r.URL.Path == davWriteCreatePath {
		s.serveDAVCreate(w, r)
		return
	}
	if r.URL.Path == davWriteStatusPath || r.URL.Path == davWriteMkdirPath {
		s.serveDAVMkdir(w, r)
		return
	}
	if davSyncRoute(r.URL.Path) {
		s.serveDAVSync(w, r)
		return
	}
	if r.URL.Path == davFilesListPath || r.URL.Path == davFilesBrowsePath || r.URL.Path == davFilesDownloadPath || r.URL.Path == davFilesQuotaPath || r.URL.Path == davFilesSnapshotPath {
		s.serveDAVFiles(w, r)
		return
	}
	if r.URL.Path == folderListPath || strings.HasPrefix(r.URL.Path, folderListPath+"/") {
		s.serveEnrolledFolders(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/files/initialize") {
		s.initializeFiles(w, r)
		return
	}
	// Payload capacity must be admitted by the handler before its AccessProvider
	// may wait on s.mu or g.mu. Control requests already own an outer slot.
	if !payload {
		if _, ok := s.filePrincipal(r); !ok {
			fileServerProblem(w, 401, "unauthorized")
			return
		}
	}
	if s.files == nil {
		fileServerProblem(w, 503, "files_storage_unavailable")
		return
	}
	s.files.ServeHTTP(w, r)
}

// Caller owns s.mu. A stamp is mandatory for files even though some older
// management routes still permit unstamped clients. Duplicate cookies fail shut.
func (s *Server) fileSessionLocked(r *http.Request) (core.Principal, bool) {
	values := r.Header.Values("X-Happy-Session")
	if len(values) != 1 || values[0] == "" {
		return core.Principal{}, false
	}
	var cookie *http.Cookie
	for _, c := range r.Cookies() {
		if c.Name == core.ManagementCookieName {
			if cookie != nil {
				return core.Principal{}, false
			}
			cookie = c
		}
	}
	if cookie == nil {
		return core.Principal{}, false
	}
	v, ok := s.sessions[cookie.Value]
	if !ok || !time.Now().Before(v.expires) {
		s.removeSessionLocked(cookie.Value)
		return core.Principal{}, false
	}
	if !s.trackedSessionMatches(r, v.principal) {
		return core.Principal{}, false
	}
	return v.principal, true
}
func (s *Server) filePrincipal(r *http.Request) (core.Principal, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.fileSessionLocked(r)
	return p, ok && s.gateway.CheckPrincipal(p) == nil
}
func (s *Server) fileAccess(r *http.Request) (fb.Access, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.fileSessionLocked(r)
	if !ok {
		return nil, &fb.Error{Code: "files_forbidden"}
	}
	// Acquisition is memory-only and atomic against transport retirement. No
	// callback, storage open, body read or worker join retains s.mu.
	return s.gateway.AcquireFileAccess(p)
}
func fileResponseHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
}
func fileServerJSON(w http.ResponseWriter, status int, value any) {
	raw, e := json.Marshal(value)
	if e != nil || len(raw) > fb.MaxIndexBytes {
		fileServerProblem(w, 503, "files_storage_unavailable")
		return
	}
	fileResponseHeaders(w)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}
func fileServerProblem(w http.ResponseWriter, status int, code string) {
	// Do not let net/http drain an unread slow HTTP/1 request body before sending
	// an early refusal. This does not alter successful keep-alive transfers.
	w.Header().Set("Connection", "close")
	fileServerJSON(w, status, map[string]string{"code": code})
}
func fileInitializationProblem(w http.ResponseWriter, e error) {
	code := e.Error()
	switch code {
	case "unauthorized", "forbidden", "closed", "identity_uninitialized":
		code = "files_forbidden"
	case "storage_limit":
		code = "files_capacity"
	case "config_conflict", "identity_conflict":
		code = "files_conflict"
	}
	code = fb.ErrorCode(&fb.Error{Code: code})
	status := 503
	switch code {
	case "files_invalid":
		status = 400
	case "files_forbidden":
		status = 403
	case "files_not_found":
		status = 404
	case "files_method":
		status = 405
	case "files_conflict", "files_name_conflict", "files_expired":
		status = 409
	case "files_size":
		status = 413
	case "files_media":
		status = 415
	case "files_range":
		status = 416
	case "files_capacity", "files_busy":
		status = 429
	}
	fileServerProblem(w, status, code)
}

var fileInitializeMedia = regexp.MustCompile(`(?i)^application/json(?:;[\t ]*charset=utf-8)?$`)

func fileInitHeaderPresent(h http.Header, name string) bool {
	_, ok := h[http.CanonicalHeaderKey(name)]
	return ok
}

// The initializer owns only bounded JSON transport. Once a typed gateway call
// starts, it is allowed to finish its already-admitted durable work even if the
// socket/context expires. No timeout goroutine fabricates a rejection/receipt.
func (s *Server) initializeFiles(w http.ResponseWriter, r *http.Request) {
	refuse := func(status int, code string) { fileServerProblem(w, status, code) }
	if r.URL.IsAbs() || r.URL.Host != "" || r.URL.Opaque != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" || r.URL.RawFragment != "" || r.URL.RawPath != "" || r.URL.EscapedPath() != r.URL.Path {
		refuse(400, "files_invalid")
		return
	}
	switch r.URL.Path {
	case "/api/files/initialize/preview", "/api/files/initialize/execute", "/api/files/initialize/cancel", "/api/files/initialize/receipt":
	default:
		refuse(404, "files_not_found")
		return
	}
	if r.Method != "POST" {
		refuse(405, "files_method")
		return
	}
	if sites := r.Header.Values("Sec-Fetch-Site"); len(sites) > 1 || (len(sites) == 1 && sites[0] != "same-origin" && sites[0] != "none") {
		refuse(403, "files_forbidden")
		return
	}
	if fileInitHeaderPresent(r.Header, "Range") || fileInitHeaderPresent(r.Header, "If-Range") {
		refuse(416, "files_range")
		return
	}
	if fileInitHeaderPresent(r.Header, "Content-Encoding") {
		refuse(415, "files_media")
		return
	}
	if fileInitHeaderPresent(r.Header, "Trailer") || len(r.Trailer) != 0 {
		refuse(400, "files_invalid")
		return
	}
	if media := r.Header.Values("Content-Type"); len(media) != 1 || !fileInitializeMedia.MatchString(media[0]) {
		refuse(415, "files_media")
		return
	}
	bound := time.Now().Add(fb.ControlTimeout)
	if d, ok := r.Context().Deadline(); ok && d.Before(bound) {
		bound = d
	}
	ctx, cancel := context.WithDeadline(r.Context(), bound)
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(bound)
	_ = rc.SetWriteDeadline(bound)
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = rc.SetReadDeadline(time.Now())
		_ = rc.SetWriteDeadline(time.Now())
		if r.Body != nil {
			_ = r.Body.Close()
		}
		close(stopped)
	})
	defer func() {
		if !stop() {
			<-stopped
		}
		cancel()
	}()
	p, ok := s.filePrincipal(r)
	if !ok {
		refuse(401, "unauthorized")
		return
	}
	if r.ContentLength > fb.MaxRequestBytes {
		refuse(413, "files_size")
		return
	}
	raw, e := io.ReadAll(io.LimitReader(r.Body, fb.MaxRequestBytes+1))
	if len(raw) > fb.MaxRequestBytes {
		refuse(413, "files_size")
		return
	}
	if e != nil || len(r.Trailer) != 0 || ctx.Err() != nil {
		refuse(400, "files_invalid")
		return
	}
	defer clear(raw)
	var value any
	switch r.URL.Path {
	case "/api/files/initialize/preview":
		var v fb.InitializeRequest
		if fb.DecodeExact(raw, &v) != nil {
			refuse(400, "files_invalid")
			return
		}
		value, e = s.gateway.PreviewFileBrowserInitialization(p, v.Version)
	case "/api/files/initialize/execute":
		var v fb.InitExecuteRequest
		if fb.DecodeExact(raw, &v) != nil {
			refuse(400, "files_invalid")
			return
		}
		value, e = s.gateway.ExecuteFileBrowserInitialization(p, v.PlanID, v.Key)
	case "/api/files/initialize/cancel":
		var v fb.InitPlanRequest
		if fb.DecodeExact(raw, &v) != nil {
			refuse(400, "files_invalid")
			return
		}
		e = s.gateway.CancelFileBrowserInitialization(p, v.PlanID)
		value = fb.CancelResult{Cancelled: e == nil}
	case "/api/files/initialize/receipt":
		var v fb.InitPlanRequest
		if fb.DecodeExact(raw, &v) != nil {
			refuse(400, "files_invalid")
			return
		}
		value, e = s.gateway.FileBrowserInitializationReceipt(p, v.PlanID)
	}
	if e != nil {
		fileInitializationProblem(w, e)
		return
	}
	fileServerJSON(w, 200, value)
}
