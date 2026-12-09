// Package webdavservice serves authenticated WebDAV over an exclusively owned
// resource domain. It never interprets a client path as an operating-system root.
package webdavservice

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/webdav"
)

// Access must be issued by a separate BUSINESS authority, not a management
// session. SubjectID must include its revocation/identity epoch. Check is live;
// AdmitMutation must atomically check authority and execute the bounded commit.
// Callbacks must not reenter the service or resource provider.
type Access interface {
	ServiceID() string
	SubjectID() string
	Context() context.Context
	Check() error
	AdmitMutation(func() error) error
	Close()
}
type Authority func(*http.Request) (Access, error)

// Transactions are exclusive snapshots. Prepare flushes and freezes staged data
// outside authority locks. Commit only publishes prepared metadata or returns
// an error (which may represent unknown durability). Rollback releases custody.
type Transaction interface {
	Prepare() error
	FileSystem() webdav.FileSystem
	Commit() error
	Rollback() error
}
type Resources interface {
	ServiceID() string
	Limits() Limits // immutable admitted bounds, never client-selected
	Begin(context.Context, string, bool) (Transaction, error)
}
type Config struct {
	RequestTimeout    time.Duration
	AllowLoopbackHTTP bool
	Prefix, ServiceID string
	Authority         Authority
	Resources         Resources
	MaxRequestBytes   int64
}
type Service struct {
	cfg     Config
	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	closed  bool
	workers sync.WaitGroup
	locks   map[string]*leaseSystem
	limits  Limits
}

var ErrUnavailable = errors.New("webdav unavailable")
var ErrCapacity = errors.New("webdav capacity exceeded")

func New(c Config) (*Service, error) {
	if !identifier(c.ServiceID) || c.Authority == nil || c.Resources == nil || c.Resources.ServiceID() != c.ServiceID || !validPath(c.Prefix) || c.Prefix == "/" || strings.HasSuffix(c.Prefix, "/") {
		return nil, os.ErrInvalid
	}
	limits := c.Resources.Limits()
	validated, err := defaults(limits)
	if err != nil || limits != validated {
		return nil, os.ErrInvalid
	}
	if c.MaxRequestBytes == 0 {
		c.MaxRequestBytes = 64 << 20
	}
	if c.MaxRequestBytes < 1 || c.MaxRequestBytes > 1<<30 {
		return nil, os.ErrInvalid
	}
	if c.RequestTimeout == 0 {
		c.RequestTimeout = 2 * time.Minute
	}
	if c.RequestTimeout < time.Millisecond || c.RequestTimeout > time.Hour {
		return nil, os.ErrInvalid
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Service{cfg: c, ctx: ctx, cancel: cancel, locks: map[string]*leaseSystem{}, limits: limits}, nil
}
func identifier(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_:.", r)) {
			return false
		}
	}
	return true
}
func validPath(p string) bool {
	if len(p) == 0 || len(p) > 2048 || p[0] != '/' || strings.ContainsAny(p, "\\\x00") || strings.Contains(p, "//") {
		return false
	}
	q := strings.TrimSuffix(p, "/")
	if q == "" {
		return true
	}
	for _, seg := range strings.Split(q[1:], "/") {
		if seg == "." || seg == ".." || len(seg) > 255 {
			return false
		}
		for _, r := range seg {
			if r < 32 || r == 127 {
				return false
			}
		}
	}
	return len(strings.Split(q, "/")) <= 33
}
func (s *Service) Close(ctx context.Context) error {
	s.mu.Lock()
	s.closed = true
	s.cancel()
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.workers.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		http.Error(w, "unavailable", 503)
		return
	}
	s.workers.Add(1)
	s.mu.Unlock()
	defer s.workers.Done()
	if r.TLS == nil {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		ip := net.ParseIP(host)
		if !s.cfg.AllowLoopbackHTTP || err != nil || ip == nil || !ip.IsLoopback() {
			http.Error(w, "TLS required", http.StatusUpgradeRequired)
			return
		}
	}
	// Even OPTIONS is authenticated. Missing and invalid authority fail closed.
	a, e := s.cfg.Authority(r)
	if e != nil || a == nil {
		if a != nil {
			a.Close()
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="WebDAV", charset="UTF-8"`)
		http.Error(w, "unauthorized", 401)
		return
	}
	defer a.Close()
	if a.ServiceID() != s.cfg.ServiceID || !identifier(a.SubjectID()) || a.Context() == nil || a.Check() != nil {
		http.Error(w, "forbidden", 403)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.RequestTimeout)
	defer cancel()
	stop := context.AfterFunc(a.Context(), cancel)
	defer stop()
	stop2 := context.AfterFunc(s.ctx, cancel)
	defer stop2()
	controller := http.NewResponseController(w)
	deadline, _ := ctx.Deadline()
	if controller.SetReadDeadline(deadline) != nil || controller.SetWriteDeadline(deadline) != nil {
		http.Error(w, "deadline-capable HTTP transport required", 503)
		return
	}
	body := r.Body
	callbackDone := make(chan struct{})
	stopBody := context.AfterFunc(ctx, func() {
		defer close(callbackDone)
		// Closing a server request body can wait on its read mutex. Interrupt the
		// real connection first so revocation cannot wait for an uploader.

		controller.SetReadDeadline(time.Now())
		controller.SetWriteDeadline(time.Now())
		if body != nil {
			body.Close()
		}
	})
	defer func() {
		if !stopBody() {
			<-callbackDone
		}
		if ctx.Err() == nil {
			controller.SetReadDeadline(time.Time{})
			controller.SetWriteDeadline(time.Time{})
		}
	}()
	if ctx.Err() != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	p := r.URL.Path
	escaped := strings.ToLower(r.URL.EscapedPath())
	if !validPath(p) || strings.Contains(escaped, "%2f") || strings.Contains(escaped, "%5c") || !(p == s.cfg.Prefix || strings.HasPrefix(p, s.cfg.Prefix+"/")) {
		http.Error(w, "invalid path", 400)
		return
	}
	const readMethods = "OPTIONS, PROPFIND, GET, HEAD"
	mode, _ := a.(interface{ ReadOnly() bool })
	readOnly := mode != nil && mode.ReadOnly()
	write := false
	switch r.Method {
	case "GET", "HEAD", "OPTIONS", "PROPFIND":
	case "PUT", "MKCOL", "COPY", "MOVE", "DELETE", "PROPPATCH", "LOCK", "UNLOCK":
		write = true
	default:
		allow := readMethods
		if !readOnly {
			allow += ", PUT, MKCOL, COPY, MOVE, DELETE, PROPPATCH, LOCK, UNLOCK"
		}
		w.Header().Set("Allow", allow)
		http.Error(w, "unsupported method", 405)
		return
	}
	// Test the capability before consuming any mutation body or admitting a
	// transaction. The Gateway also refuses publication under its auth lock.
	if readOnly && write {
		w.Header().Set("Allow", readMethods)
		http.Error(w, "read only", 403)
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "query not supported", 400)
		return
	}
	if r.Method == "COPY" || r.Method == "MOVE" {
		if overwrite := r.Header.Get("Overwrite"); overwrite != "" && overwrite != "T" && overwrite != "F" {
			http.Error(w, "invalid overwrite", 400)
			return
		}
		if r.Method == "MOVE" && r.Header.Get("Overwrite") == "" {
			r = r.Clone(ctx)
			r.Header.Set("Overwrite", "T")
		}
	}
	if d := r.Header.Get("Destination"); d != "" {
		u, err := url.Parse(d)
		if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Host != "" && u.Host != r.Host || u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https" || !validPath(u.Path) || !(u.Path == s.cfg.Prefix || strings.HasPrefix(u.Path, s.cfg.Prefix+"/")) || strings.Contains(strings.ToLower(u.EscapedPath()), "%2f") {
			http.Error(w, "invalid destination", 400)
			return
		}
		src, dst := path.Clean(p), path.Clean(u.Path)
		if src == dst || strings.HasPrefix(dst, src+"/") || strings.HasPrefix(src, dst+"/") {
			http.Error(w, "overlapping destination", 403)
			return
		}
	}
	if write && (p == s.cfg.Prefix || p == s.cfg.Prefix+"/") && r.Method != "LOCK" && r.Method != "UNLOCK" && r.Method != "PROPPATCH" {
		http.Error(w, "root is protected", 403)
		return
	}
	limit := s.cfg.MaxRequestBytes
	if r.Method != "PUT" && limit > 1<<20 {
		limit = 1 << 20
	}
	if r.ContentLength > limit {
		http.Error(w, "request too large", 413)
		return
	}
	r = r.Clone(ctx)
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if r.Method == "LOCK" {
		// x/net renders its local requested duration in the creation response,
		// not the bounded duration accepted by our LockSystem. Normalize only
		// syntactically valid oversized/default/infinite requests so the actual
		// five-minute lease and public timeout promise agree. Leave malformed
		// values untouched for the pinned protocol parser to reject.
		raw := r.Header.Get("Timeout")
		first, _, _ := strings.Cut(raw, ",")
		first = strings.TrimSpace(first)
		oversized := false
		if strings.HasPrefix(first, "Second-") {
			seconds, err := strconv.ParseUint(strings.TrimPrefix(first, "Second-"), 10, 32)
			oversized = err == nil && seconds > 300
		}
		if raw == "" || first == "Infinite" || oversized {
			r.Header.Set("Timeout", "Second-300")
		}
	}
	tx, e := s.cfg.Resources.Begin(ctx, a.SubjectID(), write)
	if e != nil {
		status := 503
		if errors.Is(e, ErrCapacity) {
			status = 507
		}
		http.Error(w, "resource unavailable", status)
		return
	}
	defer tx.Rollback()
	hashLimit := s.limits.MaxTotalBytes
	if r.Method == "PUT" {
		hashLimit = 2 * s.limits.MaxFileBytes // one old and one new representation
	}
	checked := &checkedFS{FileSystem: tx.FileSystem(), ctx: ctx, access: a,
		validator: &validatorBudget{remaining: hashLimit, fileMax: s.limits.MaxFileBytes}}
	s.mu.Lock()
	ls := s.locks[a.SubjectID()]
	if ls == nil {
		if len(s.locks) >= 64 {
			s.mu.Unlock()
			http.Error(w, "domain capacity", 507)
			return
		}
		ls = newLeaseSystem()
		s.locks[a.SubjectID()] = ls
	}
	s.mu.Unlock()
	if write {
		// Begin holds exclusive domain custody through Rollback. All protocol
		// lease changes occur on this private table until final live admission
		// commits both the file snapshot and the lease-table pointer below.
		ls, e = ls.snapshot(time.Now())
		if e != nil {
			http.Error(w, "lease snapshot unavailable", 503)
			return
		}
	}
	condition, validIf := parseIfCondition(r.Header.Get("If"))
	if !validIf || len(r.Header.Values("If")) > 1 || (condition.etag != "" && r.Method != "PUT") {
		http.Error(w, "unsupported or malformed If condition", 400)
		return
	}
	token := condition.token
	recursive := r.Method == "DELETE" || r.Method == "MOVE" || r.Method == "COPY"
	if recursive {
		paths := []string{}
		if r.Method != "COPY" {
			paths = append(paths, strings.TrimPrefix(p, s.cfg.Prefix))
		}
		if dest := r.Header.Get("Destination"); dest != "" {
			u, _ := url.Parse(dest)
			paths = append(paths, strings.TrimPrefix(u.Path, s.cfg.Prefix))
		}
		if ls.descendants(paths, token) != nil {
			http.Error(w, "descendant locked", 423)
			return
		}
	}
	locktx := &boundedLocks{LockSystem: ls, recursive: recursive}
	var protocolErr error
	h := webdav.Handler{Prefix: s.cfg.Prefix, FileSystem: checked, LockSystem: locktx, Logger: func(_ *http.Request, e error) { protocolErr = e }}
	if !write {
		if r.Method != "OPTIONS" {
			h.ServeHTTP(w, r)
			return
		}
		b := &bufferedResponse{header: make(http.Header)}
		h.ServeHTTP(b, r)
		if b.status == 0 {
			b.status = 200
		}
		if b.status >= 200 && b.status < 300 {
			if readOnly {
				b.header.Set("Allow", readMethods)
				b.header.Set("DAV", "1")
			} else {
				b.header.Set("Allow", strings.ReplaceAll(b.header.Get("Allow"), ", POST", ""))
			}
		}
		for k, v := range b.header {
			w.Header()[k] = v
		}
		w.WriteHeader(b.status)
		w.Write(b.body.Bytes())
		return
	}
	// The pinned library omits PUT and DELETE HTTP preconditions. Evaluate
	// them against the same exclusive snapshot any mutation would commit.
	ifMatch, ifNoneMatch := r.Header.Get("If-Match"), r.Header.Get("If-None-Match")
	if r.Method == "DELETE" {
		// These fields are lists; no later field line may bypass a guard.
		ifMatch = strings.Join(r.Header.Values("If-Match"), ",")
		ifNoneMatch = strings.Join(r.Header.Values("If-None-Match"), ",")
	}
	conditionalDelete := r.Method == "DELETE" && (ifMatch != "" || ifNoneMatch != "")
	existed := false
	if r.Method == "PUT" || conditionalDelete {
		fi, err := checked.Stat(ctx, strings.TrimPrefix(p, s.cfg.Prefix))
		if conditionalDelete && err != nil && !errors.Is(err, os.ErrNotExist) {
			http.Error(w, "validator unavailable", 503)
			return
		}
		existed = err == nil
		etag := ""
		if existed && fi.Mode().IsRegular() {
			etag, e = resourceETag(ctx, fi)
			if e != nil {
				http.Error(w, "validator unavailable", 503)
				return
			}
		}
		if condition.etag != "" {
			if existed && !fi.Mode().IsRegular() {
				http.Error(w, "If AND is limited to regular-file PUT", 400)
				return
			}
			// Chosen strong comparison: well-formed weak entity tags cannot
			// match our strong validator. Unmapped URIs have no matching state.
			if !existed || condition.etag != etag {
				http.Error(w, "precondition failed", 412)
				return
			}
			// Only after the ETag conjunct succeeded in this same exclusive
			// snapshot may the library confirm the remaining positive token.
			r.Header.Set("If", "(<"+token+">)")
		}
		if ifMatch != "" && (!existed || !etagMatch(ifMatch, etag, false)) {
			http.Error(w, "precondition failed", 412)
			return
		}
		if ifNoneMatch != "" && existed && etagMatch(ifNoneMatch, etag, true) {
			http.Error(w, "precondition failed", 412)
			return
		}
	}
	b := &bufferedResponse{header: make(http.Header)}
	h.ServeHTTP(b, r)
	var oversized *http.MaxBytesError
	if errors.Is(protocolErr, ErrCapacity) || errors.As(protocolErr, &oversized) {
		b.body.Reset()
		if oversized != nil {
			b.status = 413
			b.body.WriteString("request too large")
		} else {
			b.status = 507
			b.body.WriteString("resource capacity exceeded")
		}
	}
	if r.Method == "COPY" && b.status >= 200 && b.status < 300 {
		dst, _ := url.Parse(r.Header.Get("Destination"))
		if e := copyCollectionProperties(ctx, checked, strings.TrimPrefix(p, s.cfg.Prefix), strings.TrimPrefix(dst.Path, s.cfg.Prefix), r.Header.Get("Depth") != "0"); e != nil {
			locktx.rollback()
			http.Error(w, "copy metadata failed", 500)
			return
		}
	}
	success := b.status >= 200 && b.status < 300 && b.err == nil
	if success {
		if e = tx.Prepare(); e != nil {
			locktx.rollback()
			status := 503
			if errors.Is(e, ErrCapacity) {
				status = 507
			}
			http.Error(w, "snapshot preparation failed", status)
			return
		}
		e = a.AdmitMutation(func() error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err := tx.Commit(); err != nil {
				return err
			}
			if r.Method == "DELETE" || r.Method == "MOVE" {
				ls.removePath(strings.TrimPrefix(p, s.cfg.Prefix))
			}
			// This bounded memory publication cannot fail after durable file
			// commit. No other resource request can observe either table until
			// the exclusive transaction is released, and authority is still held.
			s.mu.Lock()
			s.locks[a.SubjectID()] = ls
			s.mu.Unlock()
			return nil
		})
		if e != nil {
			locktx.rollback()
			http.Error(w, "commit not confirmed; re-read before retry", 503)
			return
		}
	} else {
		locktx.rollback()
	}
	for k, v := range b.header {
		w.Header()[k] = v
	}
	if r.Method == "PUT" && existed && b.status == 201 {
		b.status = 204
		b.body.Reset()
	}
	w.WriteHeader(b.status)
	if r.Method != "HEAD" {
		w.Write(b.body.Bytes())
	}
}
func etagMatch(list, etag string, weak bool) bool {
	for _, s := range strings.Split(list, ",") {
		s = strings.TrimSpace(s)
		// RFC9110 If-None-Match uses weak comparison; If-Match and the
		// supported WebDAV AND subset retain strong comparison.
		if weak {
			s = strings.TrimPrefix(s, "W/")
		}
		if s == "*" || (etag != "" && s == etag) {
			return true
		}
	}
	return false
}

type bufferedResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
	err    error
}

func (b *bufferedResponse) Header() http.Header { return b.header }
func (b *bufferedResponse) WriteHeader(n int) {
	if b.status == 0 {
		b.status = n
	}
}
func (b *bufferedResponse) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = 200
	}
	if b.body.Len()+len(p) > 2<<20 {
		b.err = ErrCapacity
		return 0, b.err
	}
	return b.body.Write(p)
}

type boundedLocks struct {
	webdav.LockSystem
	created   []string
	recursive bool
}

func (l *boundedLocks) Create(now time.Time, d webdav.LockDetails) (string, error) {
	if l.recursive {
		d.ZeroDepth = false
	}
	if d.Duration < 0 || d.Duration > 5*time.Minute {
		d.Duration = 5 * time.Minute
	}
	t, e := l.LockSystem.Create(now, d)
	if e == nil {
		l.created = append(l.created, t)
	}
	return t, e
}
func (l *boundedLocks) Refresh(now time.Time, t string, d time.Duration) (webdav.LockDetails, error) {
	if d < 0 || d > 5*time.Minute {
		d = 5 * time.Minute
	}
	return l.LockSystem.Refresh(now, t, d)
}
func (l *boundedLocks) rollback() {
	for _, t := range l.created {
		l.LockSystem.Unlock(time.Now(), t)
	}
}

type checkedFS struct {
	webdav.FileSystem
	ctx       context.Context
	access    Access
	validator *validatorBudget
}

func (f *checkedFS) check() error {
	if e := f.ctx.Err(); e != nil {
		return e
	}
	return f.access.Check()
}
func (f *checkedFS) Mkdir(c context.Context, n string, p os.FileMode) error {
	if e := f.check(); e != nil {
		return e
	}
	return f.FileSystem.Mkdir(c, n, p)
}
func (f *checkedFS) OpenFile(c context.Context, n string, flag int, p os.FileMode) (webdav.File, error) {
	if e := f.check(); e != nil {
		return nil, e
	}
	file, e := f.FileSystem.OpenFile(c, n, flag, p)
	if e != nil {
		return nil, e
	}
	return &checkedFile{File: file, check: f.check, fs: f, name: n}, nil
}
func (f *checkedFS) RemoveAll(c context.Context, n string) error {
	if e := f.check(); e != nil {
		return e
	}
	return f.FileSystem.RemoveAll(c, n)
}
func (f *checkedFS) Rename(c context.Context, a, b string) error {
	if e := f.check(); e != nil {
		return e
	}
	return f.FileSystem.Rename(c, a, b)
}
func (f *checkedFS) Stat(c context.Context, n string) (os.FileInfo, error) {
	if e := f.check(); e != nil {
		return nil, e
	}
	info, err := f.FileSystem.Stat(c, n)
	if err != nil {
		return nil, err
	}
	return f.validatorInfo(n, info), nil
}

type checkedFile struct {
	webdav.File
	check func() error
	fs    *checkedFS
	name  string
}

func (f *checkedFile) Read(p []byte) (int, error) {
	if e := f.check(); e != nil {
		return 0, e
	}
	if len(p) > 32<<10 {
		p = p[:32<<10]
	}
	return f.File.Read(p)
}
func (f *checkedFile) Write(p []byte) (int, error) {
	if e := f.check(); e != nil {
		return 0, e
	}
	return f.File.Write(p)
}
func (f *checkedFile) Readdir(n int) ([]os.FileInfo, error) {
	if e := f.check(); e != nil {
		return nil, e
	}
	infos, err := f.File.Readdir(n)
	for i, info := range infos {
		infos[i] = f.fs.validatorInfo(path.Join(f.name, info.Name()), info)
	}
	return infos, err
}
func (f *checkedFile) Stat() (os.FileInfo, error) {
	if err := f.check(); err != nil {
		return nil, err
	}
	info, err := f.File.Stat()
	if err != nil {
		return nil, err
	}
	return f.fs.validatorInfo(f.name, info), nil
}
func (f *checkedFile) DeadProps() (map[xml.Name]webdav.Property, error) {
	if e := f.check(); e != nil {
		return nil, e
	}
	if d, ok := f.File.(webdav.DeadPropsHolder); ok {
		return d.DeadProps()
	}
	return nil, webdav.ErrNotImplemented
}
func (f *checkedFile) Patch(p []webdav.Proppatch) ([]webdav.Propstat, error) {
	if e := f.check(); e != nil {
		return nil, e
	}
	if d, ok := f.File.(webdav.DeadPropsHolder); ok {
		return d.Patch(p)
	}
	return nil, webdav.ErrNotImplemented
}

// Preserve optional property operations through the admission wrapper.
var _ io.Reader = (*checkedFile)(nil)

// x/net copies dead properties only for ordinary files. Collections require
// this explicit bounded walk in the same uncommitted snapshot.
func copyCollectionProperties(ctx context.Context, fs webdav.FileSystem, src, dst string, recurse bool) error {
	f, e := fs.OpenFile(ctx, src, os.O_RDONLY, 0)
	if e != nil {
		return e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.IsDir() {
		return e
	}
	if holder, ok := f.(webdav.DeadPropsHolder); ok {
		props, e := holder.DeadProps()
		if e != nil {
			return e
		}
		target, e := fs.OpenFile(ctx, dst, os.O_RDWR, 0)
		if e != nil {
			return e
		}
		defer target.Close()
		if h, ok := target.(webdav.DeadPropsHolder); ok {
			list := []webdav.Property{}
			for _, p := range props {
				list = append(list, p)
			}
			stats, e := h.Patch([]webdav.Proppatch{{Props: list}})
			if e != nil {
				return e
			}
			for _, stat := range stats {
				if stat.Status != 200 {
					return ErrCapacity
				}
			}
		}
	}
	if !recurse {
		return nil
	}
	children, e := f.Readdir(-1)
	if e != nil {
		return e
	}
	for _, child := range children {
		if child.IsDir() {
			if e = copyCollectionProperties(ctx, fs, path.Join(src, child.Name()), path.Join(dst, child.Name()), true); e != nil {
				return e
			}
		}
	}
	return nil
}
