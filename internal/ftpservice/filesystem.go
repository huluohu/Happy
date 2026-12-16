package ftpservice

import (
	"context"
	"errors"
	ftp "github.com/fclairamb/ftpserverlib"
	"github.com/spf13/afero"
	"golang.org/x/net/webdav"
	"happy.local/happy/internal/webdavservice"
	"io"
	"os"
	"path"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// The adapter exposes only logical VFS names; it never returns an os.File/name or
// accepts a client-selected native root. Each open owns its transaction until Close.
type privateFS struct {
	service      *Service
	access       Access
	ctx          context.Context
	control      ftp.ClientContext
	allocationMu sync.Mutex
	allocation   *uploadDeclaration
}

var errUploadLength = errors.New("upload does not match declared length")
var errUploadDeclaration = errors.New("declare the complete upload length in the destination directory, then use STOR from the beginning")

type uploadDeclaration struct {
	bytes     int64
	directory string
}

// An ALLO declaration is not an allocation on disk. It only makes the next
// upload on this one authenticated control connection length-checked.
func (f *privateFS) AllocateSpace(size int) error {
	f.ResetUploadDeclaration()
	if err := f.check(); err != nil {
		return err
	}
	if size < 0 || int64(size) > f.service.resources.Limits().MaxFileBytes || f.control == nil {
		return errUploadDeclaration
	}
	f.allocationMu.Lock()
	f.allocation = &uploadDeclaration{bytes: int64(size), directory: f.control.Path()}
	f.allocationMu.Unlock()
	return nil
}

func (f *privateFS) ResetUploadDeclaration() {
	f.allocationMu.Lock()
	f.allocation = nil
	f.allocationMu.Unlock()
}

// REST remains supported for downloads. A write restart must not treat a
// committed representation (or a guessed prefix) as a resumable upload.
func (f *privateFS) GetHandle(name string, flags int, offset int64) (ftp.FileTransfer, error) {
	if flags&(os.O_WRONLY|os.O_RDWR) == 0 {
		return f.OpenFile(name, flags, 0600)
	}
	f.allocationMu.Lock()
	declared := f.allocation
	f.allocation = nil
	f.allocationMu.Unlock()
	if offset != 0 || declared != nil &&
		(flags&(os.O_APPEND|os.O_TRUNC) != os.O_TRUNC || path.Dir(name) != declared.directory) {
		return nil, errUploadDeclaration
	}
	file, err := f.openFile(name, flags)
	if err != nil {
		return nil, err
	}
	if declared != nil {
		file.remaining = &declared.bytes
	}
	return file, nil
}

func (f *privateFS) Name() string { return "Happy owned FTPS" }
func validPath(n string) bool {
	if n == "" || len(n) > 2048 || n[0] != '/' || !utf8.ValidString(n) || strings.ContainsAny(n, "\\\x00") || strings.Contains(n, "//") || path.Clean(n) != n {
		return false
	}
	for _, seg := range strings.Split(n, "/") {
		if len(seg) > 255 {
			return false
		}
		for _, r := range seg {
			if r < 32 || r == 127 {
				return false
			}
		}
	}
	return len(strings.Split(n, "/")) <= 33
}
func (f *privateFS) check() error {
	if f.ctx.Err() != nil || f.service.ctx.Err() != nil {
		return ErrUnavailable
	}
	return f.access.Check()
}

type transaction struct {
	webdavservice.Transaction
	ctx    context.Context
	cancel context.CancelFunc
	done   func()
	once   sync.Once
}

func (f *privateFS) begin(write bool) (*transaction, error) {
	if e := f.check(); e != nil {
		return nil, e
	}
	s := f.service
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrUnavailable
	}
	s.opsWG.Add(1)
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(f.ctx, s.cfg.TransferTimeout)
	stop := context.AfterFunc(f.access.Context(), cancel)
	done := func() { stop(); cancel(); s.opsWG.Done() }
	tx, e := s.resources.Begin(ctx, f.access.SubjectID(), write)
	if e != nil {
		done()
		return nil, e
	}
	return &transaction{Transaction: tx, ctx: ctx, cancel: cancel, done: done}, nil
}
func (t *transaction) finish() error {
	var e error
	t.once.Do(func() { e = t.Transaction.Rollback(); t.done() })
	return e
}
func (f *privateFS) mutate(fn func(context.Context, webdav.FileSystem) error) error {
	tx, e := f.begin(true)
	if e != nil {
		return e
	}
	defer tx.finish()
	if e = fn(tx.ctx, tx.FileSystem()); e != nil {
		return e
	}
	if e = tx.Prepare(); e != nil {
		return e
	}
	if e = f.check(); e != nil {
		return e
	}
	return f.access.AdmitMutation(func() error {
		if tx.ctx.Err() != nil || f.service.ctx.Err() != nil {
			return ErrUnavailable
		}
		return tx.Commit()
	})
}
func (f *privateFS) Stat(n string) (os.FileInfo, error) {
	if !validPath(n) {
		return nil, os.ErrInvalid
	}
	tx, e := f.begin(false)
	if e != nil {
		return nil, e
	}
	defer tx.finish()
	return tx.FileSystem().Stat(tx.ctx, n)
}
func (f *privateFS) Open(n string) (afero.File, error) { return f.OpenFile(n, os.O_RDONLY, 0) }
func (f *privateFS) Create(n string) (afero.File, error) {
	return f.OpenFile(n, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0600)
}
func (f *privateFS) OpenFile(n string, flag int, _ os.FileMode) (afero.File, error) {
	file, err := f.openFile(n, flag)
	if err != nil {
		return nil, err
	}
	return file, nil
}
func (f *privateFS) openFile(n string, flag int) (*privateFile, error) {
	if !validPath(n) || flag & ^(os.O_RDONLY|os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND|os.O_EXCL) != 0 {
		return nil, os.ErrInvalid
	}
	write := flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND) != 0
	tx, e := f.begin(write)
	if e != nil {
		return nil, e
	}
	inner, e := tx.FileSystem().OpenFile(tx.ctx, n, flag, 0600)
	if e != nil {
		tx.finish()
		return nil, e
	}
	return &privateFile{file: inner, fs: f, tx: tx, name: n, write: write}, nil
}
func (f *privateFS) Mkdir(n string, _ os.FileMode) error {
	if !validPath(n) {
		return os.ErrInvalid
	}
	return f.mutate(func(c context.Context, fs webdav.FileSystem) error { return fs.Mkdir(c, n, 0700) })
}
func (f *privateFS) MkdirAll(string, os.FileMode) error { return ErrUnsupported }
func (f *privateFS) Remove(n string) error {
	if !validPath(n) || n == "/" {
		return os.ErrInvalid
	}
	return f.mutate(func(c context.Context, fs webdav.FileSystem) error {
		info, e := fs.Stat(c, n)
		if e != nil {
			return e
		}
		if info.IsDir() {
			d, e := fs.OpenFile(c, n, os.O_RDONLY, 0)
			if e != nil {
				return e
			}
			children, e := d.Readdir(1)
			d.Close()
			if len(children) > 0 {
				return os.ErrPermission
			}
			if e != nil && !errors.Is(e, io.EOF) {
				return e
			}
		}
		return fs.RemoveAll(c, n)
	})
}
func (f *privateFS) RemoveAll(string) error { return ErrUnsupported }
func (f *privateFS) Rename(a, b string) error {
	if !validPath(a) || !validPath(b) || a == "/" || b == "/" {
		return os.ErrInvalid
	}
	return f.mutate(func(c context.Context, fs webdav.FileSystem) error { return fs.Rename(c, a, b) })
}
func (f *privateFS) Chmod(string, os.FileMode) error            { return ErrUnsupported }
func (f *privateFS) Chown(string, int, int) error               { return ErrUnsupported }
func (f *privateFS) Chtimes(string, time.Time, time.Time) error { return ErrUnsupported }

type privateFile struct {
	mu            sync.Mutex
	file          webdav.File
	fs            *privateFS
	tx            *transaction
	name          string
	write, closed bool
	failure       error
	remaining     *int64
}

func (f *privateFile) check() error {
	if f.closed {
		return os.ErrClosed
	}
	if e := f.tx.ctx.Err(); e != nil {
		return e
	}
	return f.fs.check()
}
func (f *privateFile) Read(b []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e := f.check(); e != nil {
		return 0, e
	}
	n, e := f.file.Read(b)
	return f.checkedRead(b, n, e)
}

// Check the current grant again before handing off bytes from a read that
// may have already been in progress when business authority was withdrawn.
// The caller holds f.mu, just as during the initial check.
func (f *privateFile) checkedRead(b []byte, n int, e error) (int, error) {
	if n > 0 {
		if expired := f.check(); expired != nil {
			clear(b[:min(n, len(b))])
			return 0, expired
		}
	}
	return n, e
}

func (f *privateFile) Write(b []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e := f.check(); e != nil {
		return 0, e
	}
	return f.writeLocked(b)
}
func (f *privateFile) writeLocked(b []byte) (int, error) {
	if f.remaining != nil && int64(len(b)) > *f.remaining {
		f.failure = errUploadLength
		return 0, f.failure
	}
	n, e := f.file.Write(b)
	if e != nil {
		f.failure = e
	}
	if f.remaining != nil {
		*f.remaining -= int64(n)
	}
	return n, e
}
func (f *privateFile) Seek(n int64, w int) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e := f.check(); e != nil {
		return 0, e
	}
	return f.file.Seek(n, w)
}
func (f *privateFile) Name() string { return f.name }
func (f *privateFile) Stat() (os.FileInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e := f.check(); e != nil {
		return nil, e
	}
	return f.file.Stat()
}
func (f *privateFile) Readdir(n int) ([]os.FileInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e := f.check(); e != nil {
		return nil, e
	}
	return f.file.Readdir(n)
}
func (f *privateFile) Readdirnames(n int) ([]string, error) {
	entries, e := f.Readdir(n)
	out := make([]string, len(entries))
	for i, x := range entries {
		out[i] = x.Name()
	}
	return out, e
}
func (f *privateFile) WriteString(s string) (int, error) { return f.Write([]byte(s)) }
func (f *privateFile) ReadAt(b []byte, off int64) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e := f.check(); e != nil {
		return 0, e
	}
	old, e := f.file.Seek(0, io.SeekCurrent)
	if e != nil {
		return 0, e
	}
	defer f.file.Seek(old, io.SeekStart)
	if _, e = f.file.Seek(off, io.SeekStart); e != nil {
		return 0, e
	}
	n, e := io.ReadFull(f.file, b)
	return f.checkedRead(b, n, e)
}
func (f *privateFile) WriteAt(b []byte, off int64) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e := f.check(); e != nil {
		return 0, e
	}
	old, e := f.file.Seek(0, io.SeekCurrent)
	if e != nil {
		return 0, e
	}
	defer f.file.Seek(old, io.SeekStart)
	if _, e = f.file.Seek(off, io.SeekStart); e != nil {
		return 0, e
	}
	if f.remaining != nil {
		f.failure = errUploadDeclaration
		return 0, f.failure
	}
	return f.writeLocked(b)
}
func (f *privateFile) Sync() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e := f.check(); e != nil {
		return e
	}
	if syncer, ok := f.file.(interface{ Sync() error }); ok {
		return syncer.Sync()
	}
	return ErrUnsupported
}
func (f *privateFile) Truncate(int64) error  { return ErrUnsupported }
func (f *privateFile) TransferError(e error) { f.mu.Lock(); defer f.mu.Unlock(); f.failure = e }
func (f *privateFile) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	e := f.check()
	f.closed = true
	if f.remaining != nil && *f.remaining != 0 {
		e = errors.Join(e, errUploadLength)
	}
	e = errors.Join(e, f.failure, f.file.Close())
	defer f.tx.finish()
	if e != nil || !f.write {
		return e
	}
	if e = f.tx.Prepare(); e != nil {
		return e
	}
	if e = f.fs.check(); e != nil {
		return e
	}
	return f.fs.access.AdmitMutation(func() error {
		if f.tx.ctx.Err() != nil || f.fs.service.ctx.Err() != nil {
			return ErrUnavailable
		}
		return f.tx.Commit()
	})
}
