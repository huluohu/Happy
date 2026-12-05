package webdavservice

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"sync"

	"golang.org/x/net/webdav"
)

// Limits bound the entire resource domain, not each credential separately.
// Physical mutation staging can temporarily require twice the committed size.
type Limits struct {
	MaxFileBytes, MaxTotalBytes int64
	MaxEntries                  int
}
type manifest struct {
	Schema  int
	Service string
	Limits  Limits
	Scopes  map[string]string
}

// PrivateResources owns a newly created private directory beneath a caller-
// admitted, pinned data root. The caller MUST hold its exclusive lifetime lock,
// and must not grant another process or local user write access to that root.
// No arbitrary existing directory is adopted and no filebrowser blob is exposed.
// Native filesystem calls can block: Close must follow Service.Close+drain.
// DescriptorCustody is trusted native admission, never configuration or HTTP input.
// It must enforce private modes, effective owner, single-link files and ACL proof.
type DescriptorCustody func(*os.File, bool) bool

type PrivateResources struct {
	custody      DescriptorCustody
	parent, root *os.Root
	name         string
	serviceID    string
	limits       Limits
	info         os.FileInfo
	dir          *os.File
	manifest     manifest
	gate         chan struct{}
	mu           sync.Mutex
	closed       bool
	fenced       error
}

func privateName(service string) string {
	h := sha256.Sum256([]byte(service))
	return "private-webdav-" + hex.EncodeToString(h[:16])
}
func defaults(l Limits) (Limits, error) {
	if l.MaxFileBytes == 0 {
		l.MaxFileBytes = 64 << 20
	}
	if l.MaxTotalBytes == 0 {
		l.MaxTotalBytes = 256 << 20
	}
	if l.MaxEntries == 0 {
		l.MaxEntries = 1024
	}
	if l.MaxFileBytes < 1 || l.MaxFileBytes > 1<<30 || l.MaxTotalBytes < l.MaxFileBytes || l.MaxTotalBytes > 4<<30 || l.MaxEntries < 1 || l.MaxEntries > 4096 {
		return l, os.ErrInvalid
	}
	return l, nil
}
func CreatePrivate(parent *os.Root, service string, l Limits) (*PrivateResources, error) {
	return CreatePrivateWithCustody(parent, service, l, privateDescriptor)
}
func CreatePrivateWithCustody(parent *os.Root, service string, l Limits, custody DescriptorCustody) (*PrivateResources, error) {
	if parent == nil || custody == nil || !identifier(service) {
		return nil, os.ErrInvalid
	}
	var e error
	l, e = defaults(l)
	if e != nil {
		return nil, e
	}
	// Check the parent's descriptor before creation. This is additional checking,
	// not a replacement for the caller's ancestry/ACL/lifetime-lock admission.
	p, e := parent.OpenRoot(".")
	if e != nil {
		return nil, e
	}
	fd, e := p.Open(".")
	if e != nil {
		p.Close()
		return nil, e
	}
	defer fd.Close()
	if !custody(fd, true) {
		p.Close()
		return nil, ErrUnavailable
	}
	name := privateName(service)
	if e = p.Mkdir(name, 0700); e != nil {
		p.Close()
		return nil, e
	}
	root, e := p.OpenRoot(name)
	if e != nil {
		p.Close()
		return nil, e
	}
	dir, e := root.Open(".")
	if e != nil {
		root.Close()
		p.Close()
		return nil, e
	}
	info, e := dir.Stat()
	if e != nil || !custody(dir, true) {
		dir.Close()
		root.Close()
		p.Close()
		return nil, ErrUnavailable
	}
	r := &PrivateResources{custody: custody, parent: p, root: root, name: name, dir: dir, info: info, serviceID: service, limits: l, manifest: manifest{1, service, l, map[string]string{}}, gate: make(chan struct{}, 1)}
	if e = r.persist(r.manifest); e == nil {
		e = fd.Sync()
	}
	if e != nil {
		r.Close()
		return nil, e
	}
	return r, nil
}

// OpenPrivate reopens ONLY the directory this module exclusively created.
// It is not an import operation. Unknown files, unsafe ACLs or malformed state
// fail closed. In-memory WebDAV lock leases intentionally do not survive reopen.
func OpenPrivate(parent *os.Root, service string) (*PrivateResources, error) {
	return OpenPrivateWithCustody(parent, service, privateDescriptor)
}
func OpenPrivateWithCustody(parent *os.Root, service string, custody DescriptorCustody) (*PrivateResources, error) {
	if parent == nil || custody == nil || !identifier(service) {
		return nil, os.ErrInvalid
	}
	p, e := parent.OpenRoot(".")
	if e != nil {
		return nil, e
	}
	root, e := p.OpenRoot(privateName(service))
	if e != nil {
		p.Close()
		return nil, e
	}
	dir, e := root.Open(".")
	if e != nil {
		root.Close()
		p.Close()
		return nil, e
	}
	r := &PrivateResources{custody: custody, parent: p, root: root, name: privateName(service), serviceID: service, dir: dir, gate: make(chan struct{}, 1)}
	bad := func(e error) (*PrivateResources, error) { r.Close(); return nil, e }
	r.info, e = dir.Stat()
	if e != nil || !custody(dir, true) {
		return bad(ErrUnavailable)
	}
	f, e := root.Open("manifest.json")
	if e != nil {
		return bad(e)
	}
	if !r.custody(f, false) {
		f.Close()
		return bad(ErrUnavailable)
	}
	raw, e := io.ReadAll(io.LimitReader(f, 64<<10))
	f.Close()
	if e != nil || len(raw) >= 64<<10 {
		return bad(ErrUnavailable)
	}
	if exactJSON(raw, &r.manifest) != nil || r.manifest.Schema != 1 || r.manifest.Service != service || r.manifest.Scopes == nil || len(r.manifest.Scopes) > 64 {
		return bad(ErrUnavailable)
	}
	l, e := defaults(r.manifest.Limits)
	if e != nil || l != r.manifest.Limits {
		return bad(ErrUnavailable)
	}
	r.limits = l
	allowed := map[string]bool{"manifest.json": true}
	for key, gen := range r.manifest.Scopes {
		if len(key) != 64 || !hexString(key) || !generation(gen) {
			return bad(ErrUnavailable)
		}
		allowed[gen] = true
		if _, _, e = r.usage(gen + "/data"); e != nil {
			return bad(e)
		}
		if _, e = r.readProps(gen); e != nil {
			return bad(e)
		}
	}
	entries, e := dir.ReadDir(-1)
	if e != nil {
		return bad(e)
	}
	for _, entry := range entries {
		if !allowed[entry.Name()] {
			return bad(ErrUnavailable)
		}
	}
	if e = r.check(); e != nil {
		return bad(e)
	}
	return r, nil
}
func hexString(s string) bool {
	_, e := hex.DecodeString(s)
	return e == nil && strings.ToLower(s) == s
}
func generation(s string) bool                { return len(s) == 34 && strings.HasPrefix(s, "g-") && hexString(s[2:]) }
func (r *PrivateResources) ServiceID() string { return r.serviceID }
func (r *PrivateResources) check() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return os.ErrClosed
	}
	if r.fenced != nil {
		return r.fenced
	}
	info, e := r.parent.Lstat(r.name)
	if e != nil || !os.SameFile(r.info, info) || !r.custody(r.dir, true) {
		r.fenced = ErrUnavailable
		return r.fenced
	}
	return nil
}
func (r *PrivateResources) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	var e error
	if r.dir != nil {
		e = r.dir.Close()
	}
	if r.root != nil {
		e = errors.Join(e, r.root.Close())
	}
	if r.parent != nil {
		e = errors.Join(e, r.parent.Close())
	}
	return e
}
func (r *PrivateResources) persist(m manifest) error {
	raw, e := json.Marshal(m)
	if e != nil {
		return e
	}
	tmp := "manifest-" + randomID()
	f, e := r.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(raw)
	if e == nil {
		e = f.Sync()
	}
	e = errors.Join(e, f.Close())
	if e != nil {
		return e
	}
	if e = r.root.Rename(tmp, "manifest.json"); e != nil {
		return e
	}
	return r.dir.Sync()
}
func randomID() string {
	b := make([]byte, 16)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
}

type privateTx struct {
	owner                  *PrivateResources
	ctx                    context.Context
	key, gen, old          string
	write, done, published bool
	prepared, committed    bool
	root                   *os.Root
	props                  map[string][]webdav.Property
	bytes, otherBytes      int64
	entries, otherEntries  int
	err                    error
}

func (r *PrivateResources) Begin(ctx context.Context, subject string, write bool) (Transaction, error) {
	if !identifier(subject) {
		return nil, os.ErrPermission
	}
	select {
	case r.gate <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	fail := func(e error) (Transaction, error) { <-r.gate; return nil, e }
	if e := r.check(); e != nil {
		return fail(e)
	}
	keyhash := sha256.Sum256([]byte(subject))
	key := hex.EncodeToString(keyhash[:])
	old := r.manifest.Scopes[key]
	if old == "" && len(r.manifest.Scopes) >= 64 {
		return fail(ErrCapacity)
	}
	tx := &privateTx{owner: r, ctx: ctx, key: key, old: old, write: write, props: map[string][]webdav.Property{}}
	for k, gen := range r.manifest.Scopes {
		b, n, e := r.usage(gen + "/data")
		if e != nil {
			return fail(e)
		}
		if k == key {
			tx.bytes = b
			tx.entries = n
		} else {
			tx.otherBytes += b
			tx.otherEntries += n
		}
	}
	if write || old == "" {
		tx.gen = "g-" + randomID()
		if e := r.root.Mkdir(tx.gen, 0700); e != nil {
			return fail(e)
		}
		if e := r.root.Mkdir(tx.gen+"/data", 0700); e != nil {
			r.root.RemoveAll(tx.gen)
			return fail(e)
		}
		if old != "" {
			if e := r.clone(ctx, old+"/data", tx.gen+"/data"); e != nil {
				r.root.RemoveAll(tx.gen)
				return fail(e)
			}
		}
	} else {
		tx.gen = old
	}
	if old != "" {
		var e error
		tx.props, e = r.readProps(old)
		if e != nil {
			if tx.gen != old {
				r.root.RemoveAll(tx.gen)
			}
			return fail(e)
		}
	}
	var e error
	tx.root, e = r.root.OpenRoot(tx.gen + "/data")
	if e != nil {
		if tx.gen != old {
			r.root.RemoveAll(tx.gen)
		}
		return fail(e)
	}
	return tx, nil
}
func (r *PrivateResources) usage(base string) (int64, int, error) {
	var bytes int64
	count := 0
	e := fs.WalkDir(r.root.FS(), base, func(n string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		f, e := r.root.Open(n)
		if e != nil {
			return e
		}
		defer f.Close()
		if !r.custody(f, d.IsDir()) {
			return ErrUnavailable
		}
		if d.Type()&os.ModeSymlink != 0 {
			return ErrUnavailable
		}
		if n == base {
			return nil
		}
		info, e := d.Info()
		if e != nil {
			return e
		}
		count++
		if !info.IsDir() {
			if !info.Mode().IsRegular() || info.Size() > r.manifest.Limits.MaxFileBytes {
				return ErrUnavailable
			}
			bytes += info.Size()
		}
		if count > r.manifest.Limits.MaxEntries || bytes > r.manifest.Limits.MaxTotalBytes {
			return ErrCapacity
		}
		return nil
	})
	return bytes, count, e
}
func (r *PrivateResources) clone(ctx context.Context, src, dst string) error {
	return fs.WalkDir(r.root.FS(), src, func(n string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		if n == src {
			return nil
		}
		target := dst + strings.TrimPrefix(n, src)
		if d.IsDir() {
			return r.root.Mkdir(target, 0700)
		}
		in, e := r.root.Open(n)
		if e != nil {
			return e
		}
		defer in.Close()
		if !r.custody(in, false) {
			return ErrUnavailable
		}
		out, e := r.root.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		_, e = io.Copy(out, &contextReader{ctx: ctx, r: in})
		e = errors.Join(e, out.Close())
		if e != nil {
			return e
		}
		info, e := in.Stat()
		if e != nil {
			return e
		}
		return r.root.Chtimes(target, info.ModTime(), info.ModTime())
	})
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *contextReader) Read(b []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	if len(b) > 32<<10 {
		b = b[:32<<10]
	}
	return r.r.Read(b)
}
func (r *PrivateResources) readProps(gen string) (map[string][]webdav.Property, error) {
	p := map[string][]webdav.Property{}
	f, e := r.root.Open(gen + "/props.json")
	if os.IsNotExist(e) {
		return p, nil
	}
	if e != nil {
		return nil, e
	}
	defer f.Close()
	if !r.custody(f, false) {
		return nil, ErrUnavailable
	}
	b, e := io.ReadAll(io.LimitReader(f, 1<<20))
	if e != nil || len(b) >= 1<<20 {
		return nil, ErrUnavailable
	}
	return decodePrivateDAVProperties(b)
}

func decodePrivateDAVProperties(b []byte) (map[string][]webdav.Property, error) {
	var p map[string][]webdav.Property
	if exactJSON(b, &p) != nil || p == nil {
		return nil, ErrUnavailable
	}
	for name, props := range p {
		checkedName := name
		if name == "." {
			checkedName = ""
		}
		if _, e := resourcePath("/" + checkedName); e != nil || len(props) > 64 {
			return nil, ErrUnavailable
		}
	}
	return p, nil
}
func (tx *privateTx) FileSystem() webdav.FileSystem { return tx }
func (tx *privateTx) check(write bool) error {
	if tx.done || tx.published {
		return os.ErrClosed
	}
	if tx.err != nil {
		return tx.err
	}
	if e := tx.ctx.Err(); e != nil {
		return e
	}
	if write && tx.prepared {
		return os.ErrClosed
	}
	if write && !tx.write {
		return os.ErrPermission
	}
	return tx.owner.check()
}
func (tx *privateTx) Prepare() error {
	if e := tx.check(true); e != nil {
		return e
	}
	if tx.bytes+tx.otherBytes > tx.owner.manifest.Limits.MaxTotalBytes || tx.entries+tx.otherEntries > tx.owner.manifest.Limits.MaxEntries {
		return ErrCapacity
	}
	raw, e := json.Marshal(tx.props)
	if e != nil || len(raw) >= 1<<20 {
		return ErrCapacity
	}
	if e = tx.owner.root.WriteFile(tx.gen+"/props.json", raw, 0600); e != nil {
		return e
	}
	e = fs.WalkDir(tx.owner.root.FS(), tx.gen, func(n string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if e = tx.ctx.Err(); e != nil {
			return e
		}
		f, e := tx.owner.root.Open(n)
		if e != nil {
			return e
		}
		defer f.Close()
		if !tx.owner.custody(f, d.IsDir()) {
			return ErrUnavailable
		}
		return f.Sync()
	})
	if e != nil {
		return e
	}
	if e = tx.owner.check(); e != nil {
		return e
	}
	tx.prepared = true
	return nil
}
func (tx *privateTx) Commit() error {
	if e := tx.check(false); e != nil {
		return e
	}
	if !tx.prepared || !tx.write {
		return os.ErrInvalid
	}
	var e error

	m := tx.owner.manifest
	m.Scopes = make(map[string]string, len(m.Scopes)+1)
	for k, v := range tx.owner.manifest.Scopes {
		m.Scopes[k] = v
	}
	m.Scopes[tx.key] = tx.gen
	// Publication can be visible even if a directory sync fails. Fence the whole
	// provider, retain both generations, and never turn that into an absent claim.
	tx.published = true
	if e = tx.owner.persist(m); e != nil {
		tx.owner.mu.Lock()
		tx.owner.fenced = ErrUnavailable
		tx.owner.mu.Unlock()
		return e
	}
	tx.owner.manifest = m
	tx.committed = true
	return nil
}
func (tx *privateTx) Rollback() error {
	if tx.done {
		return nil
	}
	tx.done = true
	e := tx.root.Close()
	if tx.gen != tx.old && !tx.published {
		e = errors.Join(e, tx.owner.root.RemoveAll(tx.gen))
	}
	if tx.committed && tx.old != "" {
		e = errors.Join(e, tx.owner.root.RemoveAll(tx.old))
		if e == nil {
			e = tx.owner.dir.Sync()
		}
	}
	if e != nil {
		tx.owner.mu.Lock()
		tx.owner.fenced = ErrUnavailable
		tx.owner.mu.Unlock()
	}
	<-tx.owner.gate
	return e
}
func resourcePath(n string) (string, error) {
	if n == "" {
		n = "/"
	}
	if !validPath(n) {
		return "", os.ErrPermission
	}
	n = strings.Trim(n, "/")
	if n == "" {
		n = "."
	}
	return n, nil
}
func (tx *privateTx) resolve(n string, create bool) (string, error) {
	p, e := resourcePath(n)
	if e != nil {
		return "", e
	}
	if p == "." {
		return p, nil
	}
	parts := strings.Split(p, "/")
	for i := range parts {
		q := strings.Join(parts[:i+1], "/")
		info, e := tx.root.Lstat(q)
		if os.IsNotExist(e) && create && i == len(parts)-1 {
			return p, nil
		}
		if e != nil {
			return "", e
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() && !info.Mode().IsRegular() {
			return "", os.ErrPermission
		}
		f, e := tx.root.Open(q)
		if e != nil {
			return "", e
		}
		ok := tx.owner.custody(f, info.IsDir())
		f.Close()
		if !ok {
			return "", ErrUnavailable
		}
	}
	return p, nil
}
func (tx *privateTx) Mkdir(c context.Context, n string, _ os.FileMode) error {
	if e := tx.check(true); e != nil {
		return e
	}
	p, e := tx.resolve(n, true)
	if e != nil {
		return e
	}
	if tx.entries+tx.otherEntries >= tx.owner.manifest.Limits.MaxEntries {
		return ErrCapacity
	}
	e = tx.root.Mkdir(p, 0700)
	if e == nil {
		tx.entries++
	}
	return e
}
func (tx *privateTx) Stat(c context.Context, n string) (os.FileInfo, error) {
	if e := tx.check(false); e != nil {
		return nil, e
	}
	p, e := tx.resolve(n, false)
	if e != nil {
		return nil, e
	}
	return tx.root.Stat(p)
}
func (tx *privateTx) OpenFile(c context.Context, n string, flag int, _ os.FileMode) (webdav.File, error) {
	write := flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND) != 0
	if e := tx.check(write); e != nil {
		return nil, e
	}
	p, e := tx.resolve(n, flag&os.O_CREATE != 0)
	if e != nil {
		return nil, e
	}
	if p == "." && flag&(os.O_CREATE|os.O_TRUNC|os.O_APPEND) != 0 {
		return nil, os.ErrPermission
	}
	old, e := tx.root.Stat(p)
	exists := e == nil
	if e != nil && !os.IsNotExist(e) {
		return nil, e
	}
	if !exists && tx.entries+tx.otherEntries >= tx.owner.manifest.Limits.MaxEntries {
		return nil, ErrCapacity
	}
	nativeFlag := flag
	if exists && old.IsDir() {
		if flag&(os.O_CREATE|os.O_TRUNC|os.O_APPEND) != 0 {
			return nil, os.ErrPermission
		}
		nativeFlag = os.O_RDONLY
	}
	f, e := tx.root.OpenFile(p, nativeFlag, 0600)
	if e != nil {
		return nil, e
	}
	if !tx.owner.custody(f, exists && old.IsDir()) {
		f.Close()
		return nil, ErrUnavailable
	}
	if !exists {
		tx.entries++
	}
	if exists && flag&os.O_TRUNC != 0 {
		tx.bytes -= old.Size()
	}
	return &privateFile{File: f, tx: tx, name: p, write: write}, nil
}
func (tx *privateTx) RemoveAll(c context.Context, n string) error {
	if e := tx.check(true); e != nil {
		return e
	}
	p, e := tx.resolve(n, false)
	if e != nil {
		return e
	}
	if p == "." {
		return os.ErrPermission
	}
	b, k, e := tx.owner.usage(tx.gen + "/data/" + p)
	if e != nil {
		return e
	}
	info, e := tx.root.Stat(p)
	if e != nil {
		return e
	}
	if !info.IsDir() {
		b = info.Size()
	}
	k++
	e = tx.root.RemoveAll(p)
	if e == nil {
		tx.bytes -= b
		tx.entries -= k
		for name := range tx.props {
			if name == p || strings.HasPrefix(name, p+"/") {
				delete(tx.props, name)
			}
		}
	}
	return e
}
func (tx *privateTx) Rename(c context.Context, a, b string) error {
	if e := tx.check(true); e != nil {
		return e
	}
	src, e := tx.resolve(a, false)
	if e != nil {
		return e
	}
	dst, e := tx.resolve(b, true)
	if e != nil {
		return e
	}
	if src == "." || dst == "." || strings.HasPrefix(dst, src+"/") {
		return os.ErrPermission
	}
	e = tx.root.Rename(src, dst)
	if e == nil {
		m := map[string][]webdav.Property{}
		for name, p := range tx.props {
			if name == src || strings.HasPrefix(name, src+"/") {
				delete(tx.props, name)
				m[dst+strings.TrimPrefix(name, src)] = p
			}
		}
		for name, p := range m {
			tx.props[name] = p
		}
	}
	return e
}

type privateFile struct {
	*os.File
	tx     *privateTx
	name   string
	write  bool
	closed bool
}

func (f *privateFile) Read(p []byte) (int, error) {
	if e := f.tx.check(false); e != nil {
		return 0, e
	}
	return f.File.Read(p)
}
func (f *privateFile) Write(p []byte) (int, error) {
	if e := f.tx.check(true); e != nil {
		return 0, e
	}
	info, e := f.File.Stat()
	if e != nil {
		return 0, e
	}
	pos, e := f.File.Seek(0, io.SeekCurrent)
	if e != nil {
		return 0, e
	}
	end := pos + int64(len(p))
	growth := end - info.Size()
	if growth < 0 {
		growth = 0
	}
	l := f.tx.owner.manifest.Limits
	if end > l.MaxFileBytes || growth > l.MaxTotalBytes-f.tx.bytes-f.tx.otherBytes {
		f.tx.err = ErrCapacity
		return 0, ErrCapacity
	}
	n, e := f.File.Write(p)
	if int64(n)+pos > info.Size() {
		f.tx.bytes += int64(n) + pos - info.Size()
	}
	if e != nil {
		f.tx.err = e
	}
	return n, e
}
func (f *privateFile) Close() error {
	if f.closed {
		return nil
	}
	f.closed = true
	var e error
	if f.write {
		e = f.File.Sync()
	}
	e = errors.Join(e, f.File.Close())
	if e != nil {
		f.tx.err = e
	}
	return e
}
func (f *privateFile) Readdir(n int) ([]os.FileInfo, error) {
	if e := f.tx.check(false); e != nil {
		return nil, e
	}
	entries, e := f.File.Readdir(n)
	for _, i := range entries {
		if _, er := f.tx.resolve(path.Join("/", f.name, i.Name()), false); er != nil {
			return nil, er
		}
	}
	return entries, e
}
func (f *privateFile) DeadProps() (map[xml.Name]webdav.Property, error) {
	if e := f.tx.check(false); e != nil {
		return nil, e
	}
	m := map[xml.Name]webdav.Property{}
	for _, p := range f.tx.props[f.name] {
		p.InnerXML = append([]byte(nil), p.InnerXML...)
		m[p.XMLName] = p
	}
	return m, nil
}
func (f *privateFile) Patch(patches []webdav.Proppatch) ([]webdav.Propstat, error) {
	if e := f.tx.check(true); e != nil {
		return nil, e
	}
	m, e := f.DeadProps()
	if e != nil {
		return nil, e
	}
	all := []webdav.Property{}
	for _, patch := range patches {
		for _, p := range patch.Props {
			all = append(all, p)
			if patch.Remove {
				delete(m, p.XMLName)
			} else {
				m[p.XMLName] = p
			}
		}
	}
	list := []webdav.Property{}
	for _, p := range m {
		list = append(list, p)
	}
	raw, e := json.Marshal(list)
	if e != nil || len(list) > 64 || len(raw) > 16<<10 {
		return []webdav.Propstat{{Status: 507, Props: all}}, nil
	}
	f.tx.props[f.name] = list
	return []webdav.Propstat{{Status: 200, Props: all}}, nil
}

// PrivateDirectoryName returns only a validated module-owned leaf.
func PrivateDirectoryName(service string) (string, error) {
	if !identifier(service) {
		return "", os.ErrInvalid
	}
	return privateName(service), nil
}

// AuthorityState is memory-only and may be checked under a Gateway authority
// lock. It performs no native I/O and cannot repair or clear a custody fence.
func (r *PrivateResources) AuthorityState() (blocked, closed bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.fenced != nil, r.closed
}

// Limits returns immutable admitted limits without native I/O.
func (r *PrivateResources) Limits() Limits { return r.limits }
