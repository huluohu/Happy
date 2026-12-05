package filebrowser

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type fileHTTP struct {
	current            func() (*Store, error)
	origin, host       string
	access             AccessProvider
	controls, payloads chan struct{}
}

// NewHandler owns the non-initialization wire protocol and its shared budgets.
// The provider owns current tracked-session authorization; it must return a new
// closeable live grant per request. This handler never stores credentials.
func NewHandler(current func() (*Store, error), origin string, access AccessProvider) (http.Handler, error) {
	u, e := url.Parse(origin)
	if e != nil || current == nil || access == nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Path != "" || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || strings.Contains(origin, "#") || u.String() != origin {
		return nil, failure("files_invalid")
	}
	return &fileHTTP{current: current, origin: origin, host: u.Host, access: access, controls: make(chan struct{}, MaxControls), payloads: make(chan struct{}, MaxTransfers)}, nil
}

func fileRoute(path string) (method string, payload bool) {
	switch path {
	case "/api/files":
		return http.MethodGet, false
	case "/api/files/stages/body", "/api/files/download":
		return http.MethodPost, true
	case "/api/files/stages", "/api/files/stages/read", "/api/files/stages/cancel", "/api/files/preview", "/api/files/cancel", "/api/files/execute", "/api/files/receipt":
		return http.MethodPost, false
	}
	return "", false
}

var fileJSONMedia = regexp.MustCompile(`(?i)^application/json(?:;[\t ]*charset=utf-8)?$`)

func fileHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
}
func fileProblem(w http.ResponseWriter, err error) {
	// A refusal may precede any body read. Do not let net/http wait for the
	// remaining HTTP/1 body before emitting buffered headers for reuse.
	// Close after the response instead; successful requests keep their normal
	// keep-alive/deadline lifecycle, even through opaque middleware.
	w.Header().Set("Connection", "close")
	code := ErrorCode(err)
	status := http.StatusServiceUnavailable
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
	raw, _ := json.Marshal(ErrorResponse{Code: code})
	fileWriteJSON(w, status, raw)
}
func fileWriteJSON(w http.ResponseWriter, status int, raw []byte) {
	fileHeaders(w)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}
func fileResult(w http.ResponseWriter, status int, value any) {
	raw, e := json.Marshal(value)
	if e != nil || len(raw) > MaxIndexBytes {
		fileProblem(w, failure("files_storage_unavailable"))
		return
	}
	fileWriteJSON(w, status, raw)
}
func fileHeaderPresent(h http.Header, key string) bool {
	_, ok := h[http.CanonicalHeaderKey(key)]
	return ok
}
func fileHasTrailer(r *http.Request) bool {
	return fileHeaderPresent(r.Header, "Trailer") || len(r.Trailer) != 0
}
func fileReadJSON(r *http.Request) ([]byte, error) {
	if r.ContentLength > MaxRequestBytes {
		return nil, failure("files_size")
	}
	raw, e := io.ReadAll(io.LimitReader(r.Body, MaxRequestBytes+1))
	if len(raw) > MaxRequestBytes {
		return nil, failure("files_size")
	}
	if e != nil || fileHasTrailer(r) {
		return nil, failure("files_invalid")
	}
	return raw, nil
}
func (h *fileHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	fileHeaders(w)
	refuse := func(code string) { fileProblem(w, failure(code)) }
	if r.URL == nil || r.URL.IsAbs() || r.URL.Host != "" || r.URL.Opaque != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" || r.URL.RawFragment != "" || r.URL.RawPath != "" || r.URL.EscapedPath() != r.URL.Path {
		refuse("files_invalid")
		return
	}
	method, payload := fileRoute(r.URL.Path)
	if method == "" {
		refuse("files_not_found")
		return
	}
	if r.Method != method {
		refuse("files_method")
		return
	}
	if r.Host != h.host || (r.Method == http.MethodPost && (len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != h.origin)) {
		refuse("files_forbidden")
		return
	}
	if sites := r.Header.Values("Sec-Fetch-Site"); len(sites) > 1 || (len(sites) == 1 && sites[0] != "same-origin" && sites[0] != "none") {
		refuse("files_forbidden")
		return
	}
	if fileHeaderPresent(r.Header, "Range") || fileHeaderPresent(r.Header, "If-Range") {
		refuse("files_range")
		return
	}
	if fileHeaderPresent(r.Header, "Content-Encoding") {
		refuse("files_media")
		return
	}
	if fileHasTrailer(r) {
		refuse("files_invalid")
		return
	}
	if r.Method == http.MethodGet && (r.ContentLength != 0 || len(r.TransferEncoding) != 0) {
		refuse("files_invalid")
		return
	}
	if r.Method == http.MethodPost {
		values := r.Header.Values("Content-Type")
		if len(values) != 1 || (r.URL.Path == "/api/files/stages/body" && values[0] != "application/octet-stream") || (r.URL.Path != "/api/files/stages/body" && !fileJSONMedia.MatchString(values[0])) {
			refuse("files_media")
			return
		}
	}
	budget := h.controls
	if payload {
		budget = h.payloads
	}
	select {
	case budget <- struct{}{}:
		defer func() { <-budget }()
	default:
		refuse("files_busy")
		return
	}
	scope := newFileScope(w, r, payload)
	var grant Access
	defer func() {
		scope.finish()
		if grant != nil {
			grant.Close()
		}
	}()
	// Retain the original request for body reads: net/http attaches newly
	// discovered chunked trailers to it, not to a WithContext shallow copy.
	grant, e := h.access(r.WithContext(scope.ctx))
	if e != nil || grant == nil {
		refuse("files_forbidden")
		return
	}
	if grant.Context() == nil || grant.Check() != nil || scope.ctx.Err() != nil {
		refuse("files_forbidden")
		return
	}
	a := scope.authorize(grant)
	if payload && !scope.deadlines {
		refuse("files_storage_unavailable")
		return
	}

	s, e := h.current()
	if e != nil {
		fileProblem(w, e)
		return
	}
	if s == nil {
		refuse("files_conflict")
		return
	}
	if payload {
		h.servePayload(w, r, s, a, scope)
		return
	}
	var raw []byte
	if r.Method == http.MethodPost {
		raw, e = fileReadJSON(r)
		if e != nil {
			fileProblem(w, e)
			return
		}
		defer clear(raw)
	}
	value, status, e := fileControl(s, a, r.URL.Path, raw)
	if e != nil {
		fileProblem(w, e)
		return
	}
	if a.Check() != nil {
		refuse("files_forbidden")
		return
	}
	fileResult(w, status, value)
}
func fileControl(s *Store, a Access, path string, raw []byte) (any, int, error) {
	invalid := func() (any, int, error) { return nil, 0, failure("files_invalid") }
	switch path {
	case "/api/files":
		v, e := s.List(a)
		return v, 200, e
	case "/api/files/stages":
		var r ReserveRequest
		if DecodeExact(raw, &r) != nil {
			return invalid()
		}
		v, e := s.Reserve(a, r.Name, r.Bytes)
		return v, 201, e
	case "/api/files/stages/read":
		var r StageRequest
		if DecodeExact(raw, &r) != nil {
			return invalid()
		}
		v, e := s.ReadStage(a, r.StageID)
		return v, 200, e
	case "/api/files/stages/cancel":
		var r StageRequest
		if DecodeExact(raw, &r) != nil {
			return invalid()
		}
		e := s.CancelStage(a, r.StageID)
		return CancelResult{Cancelled: e == nil}, 200, e
	case "/api/files/preview":
		var r Mutation
		if DecodeExact(raw, &r) != nil {
			return invalid()
		}
		v, e := s.Preview(a, r)
		return v, 200, e
	case "/api/files/cancel":
		var r PlanRequest
		if DecodeExact(raw, &r) != nil {
			return invalid()
		}
		e := s.Cancel(a, r.PlanID)
		return CancelResult{Cancelled: e == nil}, 200, e
	case "/api/files/execute":
		var r ExecuteRequest
		if DecodeExact(raw, &r) != nil {
			return invalid()
		}
		v, e := s.Execute(a, r.PlanID, r.Key)
		return v, 200, e
	case "/api/files/receipt":
		var r PlanRequest
		if DecodeExact(raw, &r) != nil {
			return invalid()
		}
		v, e := s.Receipt(a, r.PlanID)
		return v, 200, e
	}
	return nil, 0, failure("files_not_found")
}

// fileScope owns actual socket deadlines, separately from Store transfer
// accounting. A context alone cannot break a blocked net/http Read or Write.
// Deadline setters and teardown are serialized, never identity or Store I/O.
type fileScope struct {
	ctx         context.Context
	cancel      context.CancelFunc
	rc          *http.ResponseController
	body        io.ReadCloser
	mu          sync.Mutex
	bound       time.Time
	timer       *time.Timer
	stop        func() bool
	stopped     chan struct{}
	stopAccess  func() bool
	grantCancel context.CancelFunc
	payload     bool
	deadlines   bool
	finished    bool
}

func newFileScope(w http.ResponseWriter, r *http.Request, payload bool) *fileScope {
	now := time.Now()
	total := ControlTimeout
	if payload {
		total = TransferTimeout
	}
	bound := now.Add(total)
	if d, ok := r.Context().Deadline(); ok && d.Before(bound) {
		bound = d
	}
	ctx, cancel := context.WithDeadline(r.Context(), bound)
	f := &fileScope{ctx: ctx, cancel: cancel, rc: http.NewResponseController(w), body: r.Body, bound: bound, stopped: make(chan struct{})}
	first := now.Add(ControlTimeout)
	if bound.Before(first) {
		first = bound
	}
	// Before authentication only shorten the management server's normal bounds.
	readErr := f.rc.SetReadDeadline(first)
	writeErr := f.rc.SetWriteDeadline(first)
	f.deadlines = readErr == nil && writeErr == nil
	f.timer = time.AfterFunc(time.Until(first), cancel)
	f.stop = context.AfterFunc(ctx, func() {
		f.mu.Lock()
		_ = f.rc.SetReadDeadline(time.Now())
		_ = f.rc.SetWriteDeadline(time.Now())
		f.mu.Unlock()
		// Force the deadline first: net/http Body.Close can wait for a blocked Read.
		if f.body != nil {
			_ = f.body.Close()
		}
		close(f.stopped)
	})
	return f
}
func (f *fileScope) authorize(a Access) Access {
	ctx := f.ctx
	if d, ok := a.Context().Deadline(); ok && d.Before(f.bound) {
		f.bound = d
		ctx, f.grantCancel = context.WithDeadline(ctx, d)
	}
	f.stopAccess = context.AfterFunc(a.Context(), f.cancel)
	return fileScopedAccess{Access: a, ctx: ctx}
}

type fileScopedAccess struct {
	Access
	ctx context.Context
}

func (a fileScopedAccess) Context() context.Context { return a.ctx }
func (a fileScopedAccess) Check() error {
	if a.ctx.Err() != nil {
		return failure("files_expired")
	}
	if e := a.Access.Check(); e != nil {
		return e
	}
	if a.ctx.Err() != nil {
		return failure("files_expired")
	}
	return nil
}
func (a fileScopedAccess) AdmitMutation(fn func() error) error {
	if a.ctx.Err() != nil {
		return failure("files_expired")
	}
	return a.Access.AdmitMutation(func() error {
		if a.ctx.Err() != nil {
			return failure("files_expired")
		}
		return fn()
	})
}
func (f *fileScope) activate(expiry time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !expiry.IsZero() && expiry.Before(f.bound) {
		f.bound = expiry
	}
	if f.finished || f.ctx.Err() != nil || !time.Now().Before(f.bound) {
		return failure("files_expired")
	}
	deadline := time.Now().Add(IdleTimeout)
	if f.bound.Before(deadline) {
		deadline = f.bound
	}
	if e := f.rc.SetReadDeadline(deadline); e != nil {
		return failure("files_storage_unavailable")
	}
	if e := f.rc.SetWriteDeadline(deadline); e != nil {
		return failure("files_storage_unavailable")
	}
	f.payload = true
	f.timer.Reset(time.Until(deadline))
	return nil
}
func (f *fileScope) progress() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.finished || f.ctx.Err() != nil || !time.Now().Before(f.bound) {
		return failure("files_expired")
	}
	deadline := time.Now().Add(IdleTimeout)
	if f.bound.Before(deadline) {
		deadline = f.bound
	}
	if e := f.rc.SetReadDeadline(deadline); e != nil {
		return failure("files_storage_unavailable")
	}
	if e := f.rc.SetWriteDeadline(deadline); e != nil {
		return failure("files_storage_unavailable")
	}
	f.timer.Reset(time.Until(deadline))
	return nil
}
func (f *fileScope) abort() bool {
	f.cancel()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.finished {
		return false
	}
	_ = f.rc.SetReadDeadline(time.Now())
	_ = f.rc.SetWriteDeadline(time.Now())
	return true
}
func (f *fileScope) finish() {
	f.timer.Stop()
	if f.stopAccess != nil {
		f.stopAccess()
	}
	// Join an already-running callback so it cannot poison a later keep-alive
	// request after the normal management deadlines have been restored.
	if !f.stop() {
		<-f.stopped
	}
	f.mu.Lock()
	// Store cancellation callbacks may finish independently of this scope's
	// own callback. Retired wrappers must never touch a subsequent request.
	f.finished = true
	if f.payload && f.ctx.Err() == nil {
		_ = f.rc.SetReadDeadline(time.Now().Add(10 * time.Second))
		_ = f.rc.SetWriteDeadline(time.Now().Add(15 * time.Second))
	}
	f.mu.Unlock()
	if f.grantCancel != nil {
		f.grantCancel()
	}
	f.cancel()
}

type fileHTTPBody struct {
	scope   *fileScope
	request *http.Request
}

func (b *fileHTTPBody) Read(p []byte) (int, error) {
	if b.scope.ctx.Err() != nil {
		return 0, failure("files_expired")
	}
	n, e := b.request.Body.Read(p)
	if fileHasTrailer(b.request) {
		return 0, failure("files_invalid")
	}
	if n > 0 {
		if err := b.scope.progress(); err != nil {
			return n, err
		}
	}
	return n, e
}
func (b *fileHTTPBody) Close() error {
	if !b.scope.abort() {
		return nil
	}
	return b.request.Body.Close()
}

type fileHTTPWriter struct {
	scope  *fileScope
	access Access
	writer http.ResponseWriter
}

func (w *fileHTTPWriter) Write(p []byte) (int, error) {
	if e := w.access.Check(); e != nil {
		return 0, e
	}
	if w.scope.ctx.Err() != nil {
		return 0, failure("files_expired")
	}
	n, e := w.writer.Write(p)
	if e == nil && n != len(p) {
		e = io.ErrShortWrite
	}
	// Flush every bounded block, including the final tail, so a successful
	// buffered Write cannot hide a blocked socket beyond the handler lifetime.
	if e == nil {
		e = w.scope.rc.Flush()
	}
	if e == nil && n > 0 {
		e = w.scope.progress()
	}
	return n, e
}
func (w *fileHTTPWriter) Close() error { w.scope.abort(); return nil }
func fileAttachment(name string) string {
	const hex = "0123456789ABCDEF"
	var encoded strings.Builder
	for _, b := range []byte(name) {
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.ContainsRune("-._~", rune(b)) {
			encoded.WriteByte(b)
		} else {
			encoded.WriteByte('%')
			encoded.WriteByte(hex[b>>4])
			encoded.WriteByte(hex[b&15])
		}
	}
	return `attachment; filename="download.bin"; filename*=UTF-8''` + encoded.String()
}
func (h *fileHTTP) servePayload(w http.ResponseWriter, r *http.Request, s *Store, a Access, scope *fileScope) {
	// Finish even small JSON/error tails while payload deadlines are still
	// installed. A buffered Write is not evidence of delivery to the socket.
	defer func() {
		if scope.payload && scope.ctx.Err() == nil {
			if err := scope.rc.Flush(); err != nil {
				scope.abort()
				panic(http.ErrAbortHandler)
			}
		}
	}()
	if r.URL.Path == "/api/files/stages/body" {
		ids := r.Header.Values("X-Happy-File-Stage")
		if len(ids) != 1 || !validID(ids[0], "s-") {
			fileProblem(w, failure("files_invalid"))
			return
		}
		stage, e := s.ReadStage(a, ids[0])
		if e != nil {
			fileProblem(w, e)
			return
		}
		if r.ContentLength >= 0 && r.ContentLength != stage.Bytes {
			fileProblem(w, failure("files_size"))
			return
		}
		if e = scope.activate(stage.ExpiresAt); e != nil {
			fileProblem(w, e)
			return
		}
		result, e := s.Upload(scope.ctx, a, stage.ID, &fileHTTPBody{scope: scope, request: r})
		if e != nil {
			fileProblem(w, e)
			return
		}
		if e = a.Check(); e != nil {
			fileProblem(w, failure("files_forbidden"))
			return
		}
		fileResult(w, 200, result)
		return
	}
	raw, e := fileReadJSON(r)
	if e != nil {
		fileProblem(w, e)
		return
	}
	defer clear(raw)
	var request DownloadRequest
	if DecodeExact(raw, &request) != nil {
		fileProblem(w, failure("files_invalid"))
		return
	}
	if e = scope.activate(time.Time{}); e != nil {
		fileProblem(w, e)
		return
	}
	download, e := s.PrepareDownload(scope.ctx, a, request)
	if e != nil {
		fileProblem(w, e)
		return
	}
	defer download.Close()
	if e = a.Check(); e != nil {
		fileProblem(w, failure("files_forbidden"))
		return
	}
	item := download.Item()
	fileHeaders(w)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(item.Bytes, 10))
	w.Header().Set("Content-Disposition", fileAttachment(item.Name))
	w.WriteHeader(200)
	_, e = download.WriteTo(&fileHTTPWriter{scope: scope, access: a, writer: w})
	closeErr := download.Close()
	if e != nil || closeErr != nil || a.Check() != nil {
		scope.abort()
		panic(http.ErrAbortHandler)
	}
}
