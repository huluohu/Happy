//go:build linux

package main

import (
	"errors"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"syscall"

	filesystem "github.com/go-filesystems/interface"
	"golang.org/x/sys/unix"
	"golang.org/x/text/unicode/norm"
	"happy.local/happy/internal/core"
)

const smbManagedFolderFileLimit int64 = 256 << 20
const smbManagedFolderBufferedLimit = 16 << 20
const smbManagedFolderListingLimit = 1024
const smbManagedFolderDepth = 8
const smbManagedFolderMoveEntryBudget = 4096
const smbFolderDirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
const smbFolderFileFlags = unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK

// smbManagedFolder is a real owner-private filesystem, not the JSON-backed
// workbench. Directory descriptors are resolved one component at a time and
// no SMB path is passed to a process-global filesystem call.
type smbManagedFolder struct {
	mu     sync.Mutex
	root   *os.File
	device uint64
	closed bool
}

func openSMBManagedFolder(path string) (*smbManagedFolder, error) {
	r, err := core.OpenSMBPrivateWorkbench(path)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	fd, err := r.Open(".")
	if err != nil {
		return nil, err
	}
	return openSMBManagedFolderHeld(fd)
}

// Takes ownership of the exact directory already held by the setup grant.
func openSMBManagedFolderHeld(fd *os.File) (*smbManagedFolder, error) {
	st, err := fd.Stat()
	if err != nil {
		fd.Close()
		return nil, err
	}
	device, _, ok := smbFolderOwned(st, true)
	if !ok || unix.Flock(int(fd.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		fd.Close()
		return nil, os.ErrPermission
	}
	return &smbManagedFolder{root: fd, device: device}, nil
}
func smbFolderOwned(s os.FileInfo, directory bool) (uint64, uint64, bool) {
	st, ok := s.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || s.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return 0, 0, false
	}
	if directory {
		if !s.IsDir() || s.Mode().Perm() != 0700 {
			return 0, 0, false
		}
	} else if !s.Mode().IsRegular() || st.Nlink != 1 || s.Mode().Perm() != 0600 || s.Size() > smbManagedFolderFileLimit {
		return 0, 0, false
	}
	return uint64(st.Dev), st.Ino, true
}
func (f *smbManagedFolder) checked(s os.FileInfo, dir bool) (uint64, error) {
	d, ino, ok := smbFolderOwned(s, dir)
	if !ok || d != f.device {
		return 0, os.ErrPermission
	}
	return ino, nil
}
func (f *smbManagedFolder) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	f.closed = true
	return f.root.Close()
}
func (*smbManagedFolder) Label() string                   { return "HAPPY" }
func (*smbManagedFolder) ReadLink(string) (string, error) { return "", os.ErrPermission }

func smbFolderOpenAt(parent *os.File, name string, flags int, mode uint32) (*os.File, error) {
	fd, err := unix.Openat(int(parent.Fd()), name, flags, mode)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}
func (f *smbManagedFolder) child(parent *os.File, name string, directory bool) (*os.File, error) {
	flags := smbFolderFileFlags | unix.O_RDONLY
	if directory {
		flags = smbFolderDirFlags
	}
	h, err := smbFolderOpenAt(parent, name, flags, 0)
	if err != nil {
		return nil, err
	}
	st, err := h.Stat()
	if err == nil {
		_, err = f.checked(st, directory)
	}
	if err != nil {
		h.Close()
		return nil, err
	}
	return h, nil
}
func smbFolderNames(dir *os.File) ([]string, error) {
	h, e := smbFolderOpenAt(dir, ".", smbFolderDirFlags, 0)
	if e != nil {
		return nil, e
	}
	defer h.Close()
	names, e := h.Readdirnames(smbManagedFolderListingLimit + 1)
	if e != nil && !errors.Is(e, io.EOF) {
		return nil, e
	}
	if len(names) > smbManagedFolderListingLimit {
		return nil, syscall.ENOSPC
	}
	return names, nil
}

// smbFolderRequireRoom is called with a workspace lock before adding an entry.
func smbFolderRequireRoom(dir *os.File) error {
	names, err := smbFolderNames(dir)
	if err != nil {
		return err
	}
	if len(names) >= smbManagedFolderListingLimit {
		return syscall.ENOSPC
	}
	return nil
}
func smbFolderLookup(parent *os.File, input string) (name string, exists bool, err error) {
	want := core.SMBDirectoryLookupKey("/" + input)
	if want == "" || want == "/" || strings.Contains(input, "/") {
		return "", false, os.ErrInvalid
	}
	names, err := smbFolderNames(parent)
	if err != nil {
		return "", false, err
	}
	for _, candidate := range names {
		if core.SMBDirectoryLookupKey("/"+candidate) != want {
			continue
		}
		if exists {
			return "", false, os.ErrInvalid
		} // no arbitrary choice among equivalent names
		name, exists = candidate, true
	}
	if !exists {
		name = input
	}
	return name, exists, nil
}
func (f *smbManagedFolder) dir(path string) (*os.File, error) {
	if f.closed {
		return nil, os.ErrClosed
	}
	if core.SMBDirectoryLookupKey(path) == "" || strings.Count(path, "/") > smbManagedFolderDepth {
		return nil, os.ErrInvalid
	}
	d, e := f.child(f.root, ".", true)
	if e != nil || path == "/" {
		return d, e
	}
	for _, p := range strings.Split(path[1:], "/") {
		name, exists, e := smbFolderLookup(d, p)
		if e != nil || !exists {
			d.Close()
			if e == nil {
				e = os.ErrNotExist
			}
			return nil, e
		}
		next, e := f.child(d, name, true)
		d.Close()
		if e != nil {
			return nil, e
		}
		d = next
	}
	return d, nil
}
func (f *smbManagedFolder) parent(path string) (*os.File, string, bool, error) {
	if path == "/" || core.SMBDirectoryLookupKey(path) == "" {
		return nil, "", false, os.ErrInvalid
	}
	ix := strings.LastIndexByte(path, '/')
	p := path[:ix]
	if p == "" {
		p = "/"
	}
	d, e := f.dir(p)
	if e != nil {
		return nil, "", false, e
	}
	name, exists, e := smbFolderLookup(d, path[ix+1:])
	if e != nil {
		d.Close()
		return nil, "", false, e
	}
	return d, name, exists, nil
}
func (f *smbManagedFolder) pathStat(parent *os.File, name string) (os.FileInfo, uint64, error) {
	var st unix.Stat_t
	if e := unix.Fstatat(int(parent.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); e != nil {
		return nil, 0, e
	}
	dir := st.Mode&unix.S_IFMT == unix.S_IFDIR
	if !dir && st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, 0, os.ErrPermission
	}
	fd, e := f.child(parent, name, dir)
	if e != nil {
		return nil, 0, e
	}
	defer fd.Close()
	s, e := fd.Stat()
	if e != nil {
		return nil, 0, e
	}
	ino, e := f.checked(s, dir)
	if e != nil || ino != st.Ino {
		return nil, 0, os.ErrPermission
	}
	return s, ino, nil
}
func (f *smbManagedFolder) Stat(path string) (filesystem.Stat, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if path == "/" {
		d, e := f.dir(path)
		if e != nil {
			return nil, e
		}
		d.Close()
		return filesystem.NewStat(040700, 0, 1), nil
	}
	d, name, exists, e := f.parent(path)
	if e != nil {
		return nil, e
	}
	defer d.Close()
	if !exists {
		return nil, os.ErrNotExist
	}
	st, id, e := f.pathStat(d, name)
	if e != nil {
		return nil, e
	}
	if st.IsDir() {
		return filesystem.NewStat(040700, 0, id), nil
	}
	return filesystem.NewStat(0100600, uint64(st.Size()), id), nil
}
func (f *smbManagedFolder) ListDir(path string) ([]filesystem.DirEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, e := f.dir(path)
	if e != nil {
		return nil, e
	}
	defer d.Close()
	names, e := smbFolderNames(d)
	if e != nil {
		return nil, e
	}
	seen := map[string]bool{}
	out := make([]filesystem.DirEntry, 0, len(names))
	for _, name := range names {
		key := core.SMBDirectoryLookupKey("/" + name)
		if key == "" {
			continue
		}
		if seen[key] {
			return nil, os.ErrInvalid
		}
		seen[key] = true
		st, id, e := f.pathStat(d, name)
		if e != nil {
			continue
		} // excluded entries are not surfaced or opened for SMB
		kind := uint8(1)
		if st.IsDir() {
			kind = 2
		}
		// Match the snapshot share's NFC wire names. Lookup and descriptor
		// operations keep using the original on-disk spelling.
		out = append(out, filesystem.NewDirEntry(id, norm.NFC.String(name), kind))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}
func (f *smbManagedFolder) OpenFile(path string) (filesystem.File, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, name, exists, e := f.parent(path)
	if e != nil {
		return nil, e
	}
	defer d.Close()
	if !exists {
		return nil, os.ErrNotExist
	}
	return f.openLeaf(d, name, true)
}
func (f *smbManagedFolder) openLeaf(parent *os.File, name string, exists bool) (*smbManagedFolderFile, error) {
	var original os.FileInfo
	flags := smbFolderFileFlags | unix.O_RDWR
	if exists {
		var e error
		original, _, e = f.pathStat(parent, name)
		if e != nil || original.IsDir() {
			return nil, os.ErrPermission
		}
	} else {
		if e := smbFolderRequireRoom(parent); e != nil {
			return nil, e
		}
		flags |= unix.O_CREAT | unix.O_EXCL
	}
	h, e := smbFolderOpenAt(parent, name, flags, 0600)
	if e != nil {
		return nil, e
	}
	file := &smbManagedFolderFile{share: f, h: h}
	st, e := file.metadata()
	if e != nil || original != nil && !os.SameFile(original, st) {
		h.Close()
		return nil, os.ErrPermission
	}
	return file, nil
}
func (f *smbManagedFolder) ReadFile(path string) ([]byte, error) {
	file, e := f.OpenFile(path)
	if e != nil {
		return nil, e
	}
	defer file.Close()
	size := file.Size()
	if size > smbManagedFolderBufferedLimit {
		return nil, syscall.ENOSPC
	}
	out := make([]byte, size)
	if size == 0 {
		return out, nil
	}
	n, e := file.ReadAt(out, 0)
	if e != nil || int64(n) != size {
		return nil, io.ErrUnexpectedEOF
	}
	return out, nil
}
func (f *smbManagedFolder) WriteFile(path string, data []byte, _ os.FileMode) error {
	if len(data) > smbManagedFolderBufferedLimit {
		return syscall.ENOSPC
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	d, name, exists, e := f.parent(path)
	if e != nil {
		return e
	}
	defer d.Close()
	file, e := f.openLeaf(d, name, exists)
	if e != nil {
		return e
	}
	h := file.h
	defer h.Close()
	if n, e := h.WriteAt(data, 0); e != nil || n != len(data) {
		if e == nil {
			return io.ErrShortWrite
		}
		return e
	}
	if e = h.Truncate(int64(len(data))); e != nil {
		return e
	}
	if e = h.Sync(); e != nil {
		return e
	}
	if !exists {
		return d.Sync()
	}
	return nil
}
func (f *smbManagedFolder) MkDir(path string, _ os.FileMode) error {
	if strings.Count(path, "/") > smbManagedFolderDepth {
		return os.ErrInvalid
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	d, name, exists, e := f.parent(path)
	if e != nil {
		return e
	}
	defer d.Close()
	if exists {
		return os.ErrExist
	}
	if e = smbFolderRequireRoom(d); e != nil {
		return e
	}
	if e = unix.Mkdirat(int(d.Fd()), name, 0700); e != nil {
		return e
	}
	return d.Sync()
}
func (f *smbManagedFolder) DeleteFile(path string) error { return f.unlink(path, false) }
func (f *smbManagedFolder) DeleteDir(path string) error  { return f.unlink(path, true) }
func (f *smbManagedFolder) unlink(path string, directory bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, name, exists, e := f.parent(path)
	if e != nil {
		return e
	}
	defer d.Close()
	if !exists {
		return os.ErrNotExist
	}
	st, _, e := f.pathStat(d, name)
	if e != nil || st.IsDir() != directory {
		return os.ErrPermission
	}
	flags := 0
	if directory {
		flags = unix.AT_REMOVEDIR
	}
	if e = unix.Unlinkat(int(d.Fd()), name, flags); e != nil {
		return e
	}
	return d.Sync()
}
func (f *smbManagedFolder) Rename(from, to string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	src, old, exists, e := f.parent(from)
	if e != nil {
		return e
	}
	defer src.Close()
	if !exists {
		return os.ErrNotExist
	}
	sourceInfo, _, e := f.pathStat(src, old)
	if e != nil {
		return e
	}
	dst, name, already, e := f.parent(to)
	if e != nil {
		return e
	}
	defer dst.Close()
	if !already {
		a, ae := src.Stat()
		b, be := dst.Stat()
		if ae != nil || be != nil {
			return os.ErrPermission
		}
		if !os.SameFile(a, b) {
			if e = smbFolderRequireRoom(dst); e != nil {
				return e
			}
		}
	}
	if already {
		a, ae := src.Stat()
		b, be := dst.Stat()
		if ae != nil || be != nil || !os.SameFile(a, b) || name != old {
			return os.ErrExist
		}
		name = to[strings.LastIndexByte(to, '/')+1:]
		if old == name {
			return nil
		}
	}
	if targetDepth := strings.Count(to, "/"); sourceInfo.IsDir() && targetDepth > strings.Count(from, "/") {
		directory, e := f.child(src, old, true)
		if e != nil {
			return e
		}
		defer directory.Close()
		opened, e := directory.Stat()
		if e != nil || !os.SameFile(sourceInfo, opened) {
			return os.ErrPermission
		}
		budget := smbManagedFolderMoveEntryBudget
		if e = f.checkMoveDepth(directory, smbManagedFolderDepth-targetDepth, &budget); e != nil {
			return e
		}
		current, _, e := f.pathStat(src, old)
		if e != nil || !os.SameFile(opened, current) {
			return os.ErrPermission
		}
	}
	if e = unix.Renameat2(int(src.Fd()), old, int(dst.Fd()), name, unix.RENAME_NOREPLACE); e != nil {
		return e
	}
	if e = dst.Sync(); e != nil {
		return e
	}
	return src.Sync()
}

// Called with the workspace locked. Descend only through validated directory
// descriptors; a symlink is never a descendant directory. Bound total entries
// as well as depth so large trees cannot make the share scan without limit.
func (f *smbManagedFolder) checkMoveDepth(dir *os.File, remaining int, budget *int) error {
	if remaining < 0 {
		return os.ErrInvalid
	}
	names, err := smbFolderNames(dir)
	if err != nil {
		return err
	}
	if len(names) > *budget {
		return syscall.ENOSPC
	}
	*budget -= len(names)
	for _, name := range names {
		var st unix.Stat_t
		if err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			continue
		}
		if remaining == 0 {
			return os.ErrInvalid
		}
		child, err := f.child(dir, name, true)
		if err != nil {
			return err
		}
		err = f.checkMoveDepth(child, remaining-1, budget)
		_ = child.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

type smbManagedFolderFile struct {
	share *smbManagedFolder
	h     *os.File
}

func (h *smbManagedFolderFile) metadata() (os.FileInfo, error) {
	if h.share.closed {
		return nil, os.ErrClosed
	}
	s, e := h.h.Stat()
	if e == nil {
		_, e = h.share.checked(s, false)
	}
	return s, e
}
func (h *smbManagedFolderFile) Close() error {
	h.share.mu.Lock()
	defer h.share.mu.Unlock()
	return h.h.Close()
}
func (h *smbManagedFolderFile) Size() int64 {
	h.share.mu.Lock()
	defer h.share.mu.Unlock()
	s, e := h.metadata()
	if e != nil {
		return 0
	}
	return s.Size()
}
func (h *smbManagedFolderFile) ReadAt(b []byte, off int64) (int, error) {
	h.share.mu.Lock()
	defer h.share.mu.Unlock()
	if _, e := h.metadata(); e != nil {
		return 0, e
	}
	return h.h.ReadAt(b, off)
}
func (h *smbManagedFolderFile) WriteAt(b []byte, off int64) (int, error) {
	h.share.mu.Lock()
	defer h.share.mu.Unlock()
	if _, e := h.metadata(); e != nil {
		return 0, e
	}
	if off < 0 || off > smbManagedFolderFileLimit-int64(len(b)) {
		return 0, syscall.ENOSPC
	}
	n, e := h.h.WriteAt(b, off)
	if e == nil {
		e = h.h.Sync()
	}
	return n, e
}
func (h *smbManagedFolderFile) Truncate(n int64) error {
	h.share.mu.Lock()
	defer h.share.mu.Unlock()
	if _, e := h.metadata(); e != nil {
		return e
	}
	if n < 0 || n > smbManagedFolderFileLimit {
		return syscall.ENOSPC
	}
	if e := h.h.Truncate(n); e != nil {
		return e
	}
	return h.h.Sync()
}
func (h *smbManagedFolderFile) Sync() error {
	h.share.mu.Lock()
	defer h.share.mu.Unlock()
	if _, e := h.metadata(); e != nil {
		return e
	}
	return h.h.Sync()
}

var _ filesystem.Opener = (*smbManagedFolder)(nil)
var _ filesystem.Filesystem = (*smbManagedFolder)(nil)
var _ filesystem.WritableFile = (*smbManagedFolderFile)(nil)
