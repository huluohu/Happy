package core

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"happy.local/happy/internal/filebrowser"
)

const privateFileRootName = "private-files-v1"
const privateFileIndex = "index.json"

// These trusted-path factories borrow the caller's data-directory lifetime
// lock. They never acquire another lock or interpret the private image grammar.
// op serializes catalog/name operations and individual write blocks, not whole
// transfers. Close deliberately does not join op or blob I/O: the caller must cancel and drain before closing.
type privateFileStorage struct {
	op               sync.Mutex
	mu               sync.Mutex
	root             *os.Root
	dir              *os.File
	path, original   string
	info             os.FileInfo
	indexInfo        os.FileInfo
	entries          map[string]os.FileInfo // protected by op; pins observed non-index inodes
	identity         filebrowser.ImageIdentity
	first, closed    bool
	fenced, closeErr error
	fault            func(string) error
	mountedMediaPin  func(*os.File) error
}

var _ filebrowser.Storage = (*privateFileStorage)(nil)

// CreatePrivateFileStorage exclusively creates and syncs a directory, not an
// image. Only the returned handle has a one-attempt absent-index capability.
func CreatePrivateFileStorage(path string) (filebrowser.Storage, error) {
	return createPrivateFileStorage(path, nil)
}

func createPrivateFileStorage(path string, expectedParent os.FileInfo) (filebrowser.Storage, error) {
	return createPrivateFileStoragePinned(path, expectedParent, nil)
}

func createPrivateFileStoragePinned(path string, expectedParent os.FileInfo, pin func(*os.File) error) (filebrowser.Storage, error) {
	p, e := privateFilePath(path)
	if e != nil {
		return nil, e
	}
	parentPath := filepath.Dir(p)
	if e = localCheckAncestry(parentPath, true); e != nil {
		return nil, e
	}
	before, e := os.Lstat(parentPath)
	if e != nil {
		return nil, e
	}
	if expectedParent != nil && !os.SameFile(expectedParent, before) {
		return nil, privateFileError()
	}
	parent, e := siteRoot(parentPath)
	if e != nil {
		return nil, e
	}
	defer parent.Close()
	fd, e := siteOpen(parent, ".")
	if e != nil {
		return nil, e
	}
	defer fd.Close()
	info, e := fd.Stat()
	if e != nil || !os.SameFile(before, info) || !localDescriptorACL(fd) {
		return nil, privateFileError()
	}
	if pin != nil {
		if e = pin(fd); e != nil {
			return nil, e
		}
	}
	if e = parent.Mkdir(privateFileRootName, 0700); e != nil {
		return nil, e
	}
	// A failure leaves the directory as evidence; it is never adopted or removed.
	s, e := openPrivateFileStoragePinned(p, pin)
	if e != nil {
		return nil, e
	}
	if e = s.dir.Sync(); e == nil {
		e = fd.Sync()
	}
	named, ne := os.Lstat(parentPath)
	if e == nil && (ne != nil || !os.SameFile(info, named) || localCheckAncestry(parentPath, true) != nil) {
		e = privateFileError()
	}
	if e == nil {
		e = s.checkRoot()
	}
	// Parent descriptor close is part of successful directory publication.
	if ce := fd.Close(); e == nil {
		e = ce
	}
	if ce := parent.Close(); e == nil {
		e = ce
	}
	if e != nil {
		s.Close()
		return nil, e
	}
	s.first = true
	return s, nil
}

func OpenPrivateFileStorage(path string) (filebrowser.Storage, error) {
	return openPrivateFileStorage(path)
}

// A wrapper, rather than returning the write-capable concrete value under a
// narrow interface, prevents inspection callers from asserting Storage.
type privateFileInspection struct{ storage *privateFileStorage }

func (s *privateFileInspection) Load() (filebrowser.Image, error) { return s.storage.Load() }
func (s *privateFileInspection) OpenBlob(id filebrowser.BlobID) (filebrowser.BlobReader, error) {
	return s.storage.OpenBlob(id)
}
func (s *privateFileInspection) Scan() (filebrowser.Inventory, error) { return s.storage.Scan() }
func (s *privateFileInspection) Close() error                         { return s.storage.Close() }
func OpenPrivateFileInspection(path string) (filebrowser.ReadStorage, error) {
	s, e := openPrivateFileStorage(path)
	if e != nil {
		return nil, e
	}
	return &privateFileInspection{s}, nil
}

func privateFileError() error { return fail("private_file_storage_unavailable") }
func privateFilePath(path string) (string, error) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return "", privateFileError()
	}
	p, e := filepath.Abs(path)
	if e != nil || filepath.Base(p) != privateFileRootName {
		return "", privateFileError()
	}
	return p, nil
}
func openPrivateFileStorage(path string) (*privateFileStorage, error) {
	return openPrivateFileStoragePinned(path, nil)
}

func openPrivateFileStoragePinned(path string, pin func(*os.File) error) (*privateFileStorage, error) {
	original, e := privateFilePath(path)
	if e != nil {
		return nil, e
	}
	before, e := os.Lstat(original)
	if e != nil || !privateFileDirectory(before) {
		return nil, privateFileError()
	}
	if e = localCheckAncestry(original, true); e != nil {
		return nil, e
	}
	p, e := filepath.EvalSymlinks(original)
	if e != nil || localCheckAncestry(p, false) != nil {
		return nil, privateFileError()
	}
	root, e := siteRoot(p)
	if e != nil {
		return nil, e
	}
	dir, e := siteOpen(root, ".")
	if e != nil {
		root.Close()
		return nil, e
	}
	s := &privateFileStorage{root: root, dir: dir, path: p, original: original, info: before, entries: make(map[string]os.FileInfo), mountedMediaPin: pin}
	bad := func(err error) (*privateFileStorage, error) { s.Close(); return nil, err }
	if e = s.checkRoot(); e != nil {
		return bad(e)
	}
	if _, e = s.scan(); e != nil {
		return bad(e)
	}
	im, info, e := s.readImage(false)
	if e != nil {
		return bad(e)
	}
	s.identity, s.indexInfo = im.Identity, info
	return s, nil
}
func privateFileDirectory(info os.FileInfo) bool {
	if info == nil {
		return false
	}
	uid, ok := localOwner(info)
	return ok && uid == uint64(os.Geteuid()) && info.Mode() == os.ModeDir|0700
}
func privateFileSame(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.Mode() == b.Mode() && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}
func (s *privateFileStorage) check() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return os.ErrClosed
	}
	return s.fenced
}
func (s *privateFileStorage) poison(e error) error {
	if e != nil {
		s.mu.Lock()
		if s.fenced == nil {
			s.fenced = e
		}
		s.mu.Unlock()
	}
	return e
}
func (s *privateFileStorage) checkpoint(point string) error {
	if e := s.check(); e != nil {
		return e
	}
	if s.fault != nil {
		if e := s.fault(point); e != nil {
			return e
		}
	}
	return s.check()
}
func (s *privateFileStorage) checkRoot() error {
	if e := s.check(); e != nil {
		return e
	}
	actual, e := s.dir.Stat()
	named, ne := os.Lstat(s.path)
	original, oe := os.Lstat(s.original)
	held, he := s.root.Stat(".")
	if e != nil || ne != nil || oe != nil || he != nil || !privateFileDirectory(actual) || !privateFileDirectory(named) || !privateFileDirectory(original) || !os.SameFile(s.info, actual) || !os.SameFile(actual, named) || !os.SameFile(actual, original) || !os.SameFile(actual, held) || !localDescriptorACL(s.dir) || localCheckAncestry(s.original, true) != nil || localCheckAncestry(s.path, false) != nil {
		return s.poison(privateFileError())
	}
	if s.mountedMediaPin != nil {
		if e := s.mountedMediaPin(s.dir); e != nil {
			return s.poison(e)
		}
	}
	return nil
}

func (s *privateFileStorage) blobLimit() int64 {
	if s.mountedMediaPin != nil {
		return filebrowser.MaxMountedFolderMediaBytes
	}
	return filebrowser.MaxFileBytes
}

// Keep the complete mode/type predicate independent of path traversal. Tests
// can exercise device metadata without creating or accessing a device node.
func privateFileOrdinary(file *os.File, info os.FileInfo, limit int64) bool {
	return info != nil && info.Mode() == 0600 && info.Size() >= 0 && info.Size() <= limit && localPrivateFile(file, info)
}

func (s *privateFileStorage) verifyFile(name string, f *os.File, expected os.FileInfo, limit int64) (os.FileInfo, error) {
	if e := s.checkRoot(); e != nil {
		return nil, e
	}
	actual, e := f.Stat()
	named, ne := s.root.Lstat(name)
	if e != nil || ne != nil || !privateFileOrdinary(f, actual, limit) || !privateFileSame(actual, named) || expected != nil && !privateFileSame(expected, actual) {
		return nil, s.poison(privateFileError())
	}
	dev, ok := privateFileDevice(actual)
	rootDev, rootOK := privateFileDevice(s.info)
	if !ok || !rootOK || dev != rootDev {
		return nil, s.poison(privateFileError())
	}
	return actual, nil
}
func (s *privateFileStorage) openFile(name string, limit int64) (*os.File, os.FileInfo, error) {
	if e := s.checkRoot(); e != nil {
		return nil, nil, e
	}
	before, e := s.root.Lstat(name)
	if e != nil {
		return nil, nil, e
	}
	f, e := siteOpen(s.root, name)
	if e != nil {
		return nil, nil, s.poison(e)
	}
	info, e := s.verifyFile(name, f, before, limit)
	if e != nil {
		f.Close()
		return nil, nil, e
	}
	if name != privateFileIndex {
		if previous, ok := s.entries[name]; ok && !privateFileSame(previous, info) {
			f.Close()
			return nil, nil, s.poison(privateFileError())
		}
		s.entries[name] = info
	}
	return f, info, nil
}

// The read-only sealing descriptor stays live across writer close, rename and
// directory sync. A pathname-only stat cannot recheck ACLs after close.
func (s *privateFileStorage) named(name string, expected os.FileInfo, sealed *os.File) error {
	_, e := s.verifyFile(name, sealed, expected, s.blobLimit())
	return e
}
func (s *privateFileStorage) readImage(continuity bool) (filebrowser.Image, os.FileInfo, error) {
	var absent filebrowser.Image
	if e := s.checkRoot(); e != nil {
		return absent, nil, e
	}
	f, info, e := s.openFile(privateFileIndex, filebrowser.MaxIndexBytes)
	if os.IsNotExist(e) {
		if continuity && s.identity.Present {
			return absent, nil, s.poison(privateFileError())
		}
		if e = s.checkRoot(); e != nil {
			return absent, nil, e
		}
		return absent, nil, nil
	}
	if e != nil {
		return absent, nil, s.poison(e)
	}
	defer f.Close()
	if continuity && (!s.identity.Present || !privateFileSame(s.indexInfo, info)) {
		return absent, nil, s.poison(privateFileError())
	}
	raw, e := io.ReadAll(io.LimitReader(f, filebrowser.MaxIndexBytes+1))
	if e != nil {
		return absent, nil, s.poison(e)
	}
	if int64(len(raw)) != info.Size() || len(raw) > filebrowser.MaxIndexBytes {
		return absent, nil, s.poison(privateFileError())
	}
	if _, e = s.verifyFile(privateFileIndex, f, info, filebrowser.MaxIndexBytes); e != nil {
		return absent, nil, e
	}
	if e = f.Close(); e != nil {
		return absent, nil, s.poison(e)
	}
	im := filebrowser.Image{Identity: filebrowser.ImageIdentity{Present: true, SHA256: sha256.Sum256(raw)}, Raw: raw}
	if continuity && im.Identity != s.identity {
		return absent, nil, s.poison(privateFileError())
	}
	return im, info, nil
}
func (s *privateFileStorage) Load() (filebrowser.Image, error) {
	s.op.Lock()
	defer s.op.Unlock()
	if e := s.checkpoint("load"); e != nil {
		return filebrowser.Image{}, s.poison(e)
	}
	im, _, e := s.readImage(true)
	return im, e
}
func privateFileBlobID(id filebrowser.BlobID) bool {
	v := string(id)
	if len(v) != 34 || !strings.HasPrefix(v, "b-") {
		return false
	}
	for _, c := range v[2:] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func privateFileTemp(name string) bool {
	if len(name) != len(".index-")+32+len(".tmp") || !strings.HasPrefix(name, ".index-") || !strings.HasSuffix(name, ".tmp") {
		return false
	}
	for _, c := range name[len(".index-") : len(name)-len(".tmp")] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// scan exposes all ordinary names. PayloadBytes is every non-index byte,
// including unexplained metadata temps. Such retained evidence blocks writes;
// the metadata reserve never grants unknown files quota amnesty.
func (s *privateFileStorage) scan() (filebrowser.Inventory, error) {
	inv := filebrowser.Inventory{Entries: []filebrowser.Entry{}}
	seen := make(map[string]bool)
	if e := s.checkRoot(); e != nil {
		return inv, e
	}
	dir, e := siteOpen(s.root, ".")
	if e != nil {
		return inv, s.poison(e)
	}
	defer dir.Close()
	for {
		entries, e := dir.ReadDir(64)
		if e != nil && e != io.EOF {
			return inv, s.poison(e)
		}
		for _, entry := range entries {
			name := entry.Name()
			limit := s.blobLimit()
			if name == privateFileIndex || privateFileTemp(name) {
				limit = filebrowser.MaxIndexBytes
			}
			f, info, e := s.openFile(name, limit)
			if e != nil {
				return inv, s.poison(e)
			}
			if e = f.Close(); e != nil {
				return inv, s.poison(e)
			}
			seen[name] = true
			inv.Entries = append(inv.Entries, filebrowser.Entry{Name: name, Bytes: info.Size(), Kind: "file"})
			if name != privateFileIndex {
				inv.PayloadBytes += info.Size()
			}
			if inv.PayloadBytes > filebrowser.MaxManagedBytes || len(inv.Entries) > filebrowser.MaxFilesTotal+2 {
				return inv, s.poison(privateFileError())
			}
		}
		if e == io.EOF {
			break
		}
	}
	if e = dir.Close(); e != nil {
		return inv, s.poison(e)
	}
	if e = s.checkRoot(); e != nil {
		return inv, e
	}
	// Only a successful checked removal releases an observed name. An empty
	// directory listing is not permission to forget missing evidence.
	for name := range s.entries {
		if !seen[name] {
			return inv, s.poison(privateFileError())
		}
	}
	sort.Slice(inv.Entries, func(i, j int) bool { return inv.Entries[i].Name < inv.Entries[j].Name })
	return inv, nil
}
func (s *privateFileStorage) Scan() (filebrowser.Inventory, error) {
	s.op.Lock()
	defer s.op.Unlock()
	if e := s.checkpoint("scan"); e != nil {
		return filebrowser.Inventory{}, s.poison(e)
	}
	if _, _, e := s.readImage(true); e != nil {
		return filebrowser.Inventory{}, e
	}
	return s.scan()
}
func (s *privateFileStorage) writable() error {
	if _, _, e := s.readImage(true); e != nil {
		return e
	}
	inv, e := s.scan()
	if e != nil {
		return e
	}
	for _, entry := range inv.Entries {
		if entry.Name != privateFileIndex && !privateFileBlobID(filebrowser.BlobID(entry.Name)) {
			return s.poison(privateFileError())
		}
	}
	return nil
}
func (s *privateFileStorage) syncDirectory(point string) error {
	if e := s.checkpoint(point); e != nil {
		return s.poison(e)
	}
	if e := s.checkRoot(); e != nil {
		return e
	}
	if e := s.dir.Sync(); e != nil {
		return s.poison(e)
	}
	return s.checkRoot()
}
func (s *privateFileStorage) Commit(previous filebrowser.ImageIdentity, next []byte) (result filebrowser.CommitResult, err error) {
	// Consume before argument validation and before waiting for serialized I/O.
	s.mu.Lock()
	first := s.first
	s.first = false
	s.mu.Unlock()
	s.op.Lock()
	defer s.op.Unlock()
	defer func() {
		if err != nil {
			s.poison(err)
		}
	}()
	if err = s.check(); err != nil {
		return
	}
	if len(next) > filebrowser.MaxIndexBytes || !previous.Present && previous.SHA256 != ([32]byte{}) || !previous.Present && !first || first && previous.Present {
		return result, privateFileError()
	}
	next = bytes.Clone(next)
	if err = s.writable(); err != nil {
		return
	}
	if previous != s.identity {
		return result, privateFileError()
	}
	name := privateFileIndex
	if previous.Present {
		var token [16]byte
		if _, err = rand.Read(token[:]); err != nil {
			return
		}
		name = ".index-" + hex.EncodeToString(token[:]) + ".tmp"
	} else {
		if err = s.checkpoint("first_create"); err != nil {
			return
		}
		if err = s.checkRoot(); err != nil {
			return
		}
	}
	f, e := s.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return result, e
	}
	if !previous.Present {
		result.MayHavePublished = true
	}
	defer f.Close()
	info, e := s.verifyFile(name, f, nil, filebrowser.MaxIndexBytes)
	if e != nil {
		return result, e
	}
	if err = s.checkpoint("index_write"); err != nil {
		return
	}
	if _, err = s.verifyFile(name, f, info, filebrowser.MaxIndexBytes); err != nil {
		return
	}
	n, e := f.Write(next)
	if e != nil {
		return result, e
	}
	if n != len(next) {
		return result, io.ErrShortWrite
	}
	info, e = s.verifyFile(name, f, nil, filebrowser.MaxIndexBytes)
	if e != nil {
		return result, e
	}
	if info.Size() != int64(len(next)) {
		return result, privateFileError()
	}
	if err = s.checkpoint("index_sync"); err != nil {
		return
	}
	if _, err = s.verifyFile(name, f, info, filebrowser.MaxIndexBytes); err != nil {
		return
	}
	if err = f.Sync(); err != nil {
		return
	}
	if _, err = s.verifyFile(name, f, info, filebrowser.MaxIndexBytes); err != nil {
		return
	}
	sealed, e := siteOpen(s.root, name)
	if e != nil {
		return result, e
	}
	defer sealed.Close()
	if _, err = s.verifyFile(name, sealed, info, filebrowser.MaxIndexBytes); err != nil {
		return
	}
	if err = s.checkpoint("index_close"); err != nil {
		return
	}
	if _, err = s.verifyFile(name, f, info, filebrowser.MaxIndexBytes); err != nil {
		return
	}
	if err = f.Close(); err != nil {
		return
	}
	if err = s.named(name, info, sealed); err != nil {
		return
	}
	if previous.Present {
		if err = s.checkpoint("before_rename"); err != nil {
			return
		}
		if err = s.named(name, info, sealed); err != nil {
			return
		}
		if _, _, err = s.readImage(true); err != nil {
			return
		}
		// Once rename is entered an OS error is conservatively ambiguous. Never
		// remove the temp, whether its name is retained, moved or replaced.
		result.MayHavePublished = true
		if err = s.root.Rename(name, privateFileIndex); err != nil {
			return
		}
		if err = s.checkpoint("after_rename"); err != nil {
			return
		}
	}
	if err = s.named(privateFileIndex, info, sealed); err != nil {
		return
	}
	if err = s.syncDirectory("directory_sync"); err != nil {
		return
	}
	if err = s.named(privateFileIndex, info, sealed); err != nil {
		return
	}
	if err = sealed.Close(); err != nil {
		return
	}
	s.indexInfo = info
	s.identity = filebrowser.ImageIdentity{Present: true, SHA256: sha256.Sum256(next)}
	result.Durable = true
	return
}
func (s *privateFileStorage) CreateBlob(id filebrowser.BlobID) (filebrowser.BlobWriter, error) {
	if !privateFileBlobID(id) {
		return nil, privateFileError()
	}
	s.op.Lock()
	defer s.op.Unlock()
	if e := s.checkpoint("create_blob"); e != nil {
		return nil, s.poison(e)
	}
	if e := s.writable(); e != nil {
		return nil, e
	}
	name := string(id)
	// Never replace a remembered inode pin, even if its name disappears
	// between the inventory check and exclusive creation.
	if _, pinned := s.entries[name]; pinned {
		return nil, privateFileError()
	}
	f, e := s.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return nil, e
	}
	info, e := s.verifyFile(name, f, nil, s.blobLimit())
	if e != nil {
		f.Close()
		return nil, e
	}
	s.entries[name] = info
	return &privateBlobWriter{storage: s, file: f, name: name, info: info}, nil
}
func (s *privateFileStorage) OpenBlob(id filebrowser.BlobID) (filebrowser.BlobReader, error) {
	if !privateFileBlobID(id) {
		return nil, privateFileError()
	}
	s.op.Lock()
	defer s.op.Unlock()
	if e := s.checkpoint("open_blob"); e != nil {
		return nil, s.poison(e)
	}
	if _, _, e := s.readImage(true); e != nil {
		return nil, e
	}
	f, info, e := s.openFile(string(id), s.blobLimit())
	if e != nil {
		return nil, e
	}
	return &privateBlobReader{storage: s, file: f, name: string(id), info: info}, nil
}
func (s *privateFileStorage) RemoveBlob(id filebrowser.BlobID) error {
	if !privateFileBlobID(id) {
		return privateFileError()
	}
	s.op.Lock()
	defer s.op.Unlock()
	if e := s.checkpoint("remove"); e != nil {
		return s.poison(e)
	}
	if e := s.writable(); e != nil {
		return e
	}
	f, info, e := s.openFile(string(id), s.blobLimit())
	if e != nil {
		return e
	}
	defer f.Close()
	if _, e = s.verifyFile(string(id), f, info, s.blobLimit()); e != nil {
		return e
	}
	if e = s.root.Remove(string(id)); e != nil {
		return s.poison(e)
	}
	if e = f.Close(); e != nil {
		return s.poison(e)
	}
	// A failure here means the name may be absent, never that a reservation is
	// free. Metadata/quota ownership remains entirely with the caller.
	if e = s.syncDirectory("remove_sync"); e != nil {
		return e
	}
	if _, e = s.root.Lstat(string(id)); !os.IsNotExist(e) {
		return s.poison(privateFileError())
	}
	delete(s.entries, string(id))
	return nil
}
func (s *privateFileStorage) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return s.closeErr
	}
	s.closed = true
	s.closeErr = errors.Join(s.dir.Close(), s.root.Close())
	return s.closeErr
}

type privateBlobReader struct {
	mu       sync.Mutex
	storage  *privateFileStorage
	file     *os.File
	name     string
	info     os.FileInfo
	closed   bool
	closeErr error
}

func (r *privateBlobReader) verify() error {
	if r.closed {
		return os.ErrClosed
	}
	_, e := r.storage.verifyFile(r.name, r.file, r.info, r.storage.blobLimit())
	return e
}
func (r *privateBlobReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.verify(); e != nil {
		return 0, e
	}
	n, e := r.file.Read(p)
	if ce := r.verify(); ce != nil {
		clear(p[:n])
		return 0, ce
	}
	return n, e
}
func (r *privateBlobReader) Seek(offset int64, whence int) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.verify(); e != nil {
		return 0, e
	}
	n, e := r.file.Seek(offset, whence)
	if ce := r.verify(); ce != nil {
		return 0, ce
	}
	return n, e
}
func (r *privateBlobReader) Verify() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return os.ErrClosed
	}
	if e := r.storage.checkpoint("verify_blob"); e != nil {
		return r.storage.poison(e)
	}
	return r.verify()
}
func (r *privateBlobReader) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.closed {
		r.closed = true
		r.closeErr = r.file.Close()
	}
	return r.closeErr
}

type privateBlobWriter struct {
	mu       sync.Mutex
	storage  *privateFileStorage
	file     *os.File
	name     string
	info     os.FileInfo
	closed   bool
	closeErr error
}

func (w *privateBlobWriter) verify() error {
	if w.closed {
		return os.ErrClosed
	}
	_, e := w.storage.verifyFile(w.name, w.file, w.info, w.storage.blobLimit())
	return e
}
func (w *privateBlobWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.storage.op.Lock()
	defer w.storage.op.Unlock()
	if e := w.verify(); e != nil {
		return 0, e
	}
	if int64(len(p)) > w.storage.blobLimit()-w.info.Size() {
		return 0, privateFileError()
	}
	if e := w.storage.checkpoint("write_blob"); e != nil {
		return 0, w.storage.poison(e)
	}
	if e := w.verify(); e != nil {
		return 0, e
	}
	n, e := w.file.Write(p)
	if e != nil {
		return n, w.storage.poison(e)
	}
	if n != len(p) {
		return n, w.storage.poison(io.ErrShortWrite)
	}
	next, ce := w.storage.verifyFile(w.name, w.file, nil, w.storage.blobLimit())
	if ce != nil {
		return n, ce
	}
	if !os.SameFile(w.info, next) || next.Size() != w.info.Size()+int64(n) {
		return n, w.storage.poison(privateFileError())
	}
	w.info = next
	w.storage.entries[w.name] = next
	return n, nil
}
func (w *privateBlobWriter) Sync() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.storage.op.Lock()
	defer w.storage.op.Unlock()
	if e := w.verify(); e != nil {
		return e
	}
	if e := w.storage.checkpoint("sync_blob"); e != nil {
		return w.storage.poison(e)
	}
	if e := w.verify(); e != nil {
		return e
	}
	if e := w.file.Sync(); e != nil {
		return w.storage.poison(e)
	}
	return w.verify()
}
func (w *privateBlobWriter) Verify() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return os.ErrClosed
	}
	if e := w.storage.checkpoint("verify_blob"); e != nil {
		return w.storage.poison(e)
	}
	return w.verify()
}
func (w *privateBlobWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return w.closeErr
	}
	w.storage.op.Lock()
	defer w.storage.op.Unlock()
	// Even a custody/checkpoint failure must release the actual descriptor.
	e := w.storage.checkpoint("close_blob")
	if e == nil {
		e = w.verify()
	}
	var sealed *os.File
	if e == nil {
		sealed, e = siteOpen(w.storage.root, w.name)
	}
	if e == nil {
		_, e = w.storage.verifyFile(w.name, sealed, w.info, w.storage.blobLimit())
	}
	w.closed = true
	if ce := w.file.Close(); e == nil {
		e = ce
	}
	if e == nil {
		e = w.storage.named(w.name, w.info, sealed)
	}
	if e == nil {
		e = w.storage.syncDirectory("directory_sync")
	}
	if e == nil {
		e = w.storage.named(w.name, w.info, sealed)
	}
	if sealed != nil {
		if ce := sealed.Close(); e == nil {
			e = ce
		}
	}
	w.closeErr = e
	if e != nil {
		w.storage.poison(e)
	}
	return e
}
