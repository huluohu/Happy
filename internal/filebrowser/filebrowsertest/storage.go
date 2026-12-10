package filebrowsertest

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"sort"
	"strings"
	"sync"

	"happy.local/happy/internal/filebrowser"
)

type retainedBlob struct {
	raw    []byte
	serial uint64
}
type retainedStorage struct {
	mu        sync.Mutex
	image     filebrowser.Image
	blobs     map[filebrowser.BlobID]*retainedBlob
	serial    uint64
	fileLimit int64
}

// Storage is a handle over synchronized retained synthetic bytes. Reopen shares
// those bytes, not process-local failures, pauses, reader counts or first-create
// capability. It deliberately does not model native metadata-temp custody.
type Storage struct {
	disk    *retainedStorage
	mu      sync.Mutex
	closed  bool
	first   bool
	readers int
	points  checkpoints
}

var _ filebrowser.Storage = (*Storage)(nil)
var _ filebrowser.ReadStorage = (*Storage)(nil)

func cloneBytes(raw []byte) []byte {
	if raw == nil {
		return nil
	}
	return append([]byte{}, raw...)
}
func copyImage(image filebrowser.Image) filebrowser.Image {
	return filebrowser.Image{Identity: image.Identity, Raw: cloneBytes(image.Raw)}
}
func presentImage(raw []byte) filebrowser.Image {
	return filebrowser.Image{Identity: filebrowser.ImageIdentity{Present: true, SHA256: sha256.Sum256(raw)}, Raw: append([]byte{}, raw...)}
}

// NewStorage deep-copies inputs verbatim without validation or repair. Native-
// faithful tests supply well-formed presence/hash identities. Deliberately
// inconsistent inputs remain available for negative tests, not native claims.
func NewStorage(initial filebrowser.Image, blobs map[filebrowser.BlobID][]byte) *Storage {
	d := &retainedStorage{image: copyImage(initial), blobs: map[filebrowser.BlobID]*retainedBlob{}, fileLimit: filebrowser.MaxFileBytes}
	for id, raw := range blobs {
		d.serial++
		d.blobs[id] = &retainedBlob{raw: cloneBytes(raw), serial: d.serial}
	}
	return &Storage{disk: d, first: !initial.Identity.Present}
}
func NewMountedMediaStorage(initial filebrowser.Image) *Storage {
	s := NewStorage(initial, nil)
	s.disk.fileLimit = filebrowser.MaxMountedFolderMediaBytes
	return s
}
func (s *Storage) CheckMountedMediaRoom(size int64) error {
	if s.disk.fileLimit != filebrowser.MaxMountedFolderMediaBytes || size <= filebrowser.MaxFileBytes || size > s.disk.fileLimit {
		return &filebrowser.Error{Code: "files_storage_unavailable"}
	}
	return s.check()
}

func (s *Storage) FailOnce(point Point, err error) { s.points.failOnce(point, err) }
func (s *Storage) Pause(point Point) *Barrier      { return s.points.pause(point) }
func (s *Storage) Calls() []Point                  { return s.points.snapshot() }
func (s *Storage) Snapshot() (filebrowser.Image, map[filebrowser.BlobID][]byte) {
	s.disk.mu.Lock()
	defer s.disk.mu.Unlock()
	blobs := map[filebrowser.BlobID][]byte{}
	for id, b := range s.disk.blobs {
		blobs[id] = cloneBytes(b.raw)
	}
	return copyImage(s.disk.image), blobs
}
func (s *Storage) OpenReaders() int { s.mu.Lock(); defer s.mu.Unlock(); return s.readers }
func (s *Storage) Reopen() *Storage { return &Storage{disk: s.disk} }
func (s *Storage) check() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("closed fake storage")
	}
	return nil
}
func (s *Storage) checkpoint(point Point) error {
	if e := s.check(); e != nil {
		return e
	}
	if e := s.points.hit(point); e != nil {
		return e
	}
	return s.check()
}
func (s *Storage) Close() error { s.mu.Lock(); defer s.mu.Unlock(); s.closed = true; return nil }
func (s *Storage) Load() (filebrowser.Image, error) {
	if e := s.checkpoint(PointLoad); e != nil {
		return filebrowser.Image{}, e
	}
	s.disk.mu.Lock()
	defer s.disk.mu.Unlock()
	return copyImage(s.disk.image), nil
}
func (s *Storage) Scan() (filebrowser.Inventory, error) {
	if e := s.checkpoint(PointScan); e != nil {
		return filebrowser.Inventory{}, e
	}
	s.disk.mu.Lock()
	defer s.disk.mu.Unlock()
	inventory := filebrowser.Inventory{Entries: []filebrowser.Entry{}}
	if s.disk.image.Identity.Present {
		inventory.Entries = append(inventory.Entries, filebrowser.Entry{Name: "index.json", Bytes: int64(len(s.disk.image.Raw)), Kind: "file"})
	}
	for id, b := range s.disk.blobs {
		n := int64(len(b.raw))
		inventory.PayloadBytes += n
		inventory.Entries = append(inventory.Entries, filebrowser.Entry{Name: string(id), Bytes: n, Kind: "file"})
	}
	sort.Slice(inventory.Entries, func(i, j int) bool { return inventory.Entries[i].Name < inventory.Entries[j].Name })
	return inventory, nil
}
func (s *Storage) matches(previous filebrowser.ImageIdentity) bool {
	s.disk.mu.Lock()
	defer s.disk.mu.Unlock()
	return s.disk.image.Identity == previous
}
func (s *Storage) publish(previous filebrowser.ImageIdentity, next []byte) error {
	s.disk.mu.Lock()
	defer s.disk.mu.Unlock()
	if s.disk.image.Identity != previous {
		return errors.New("fake image continuity conflict")
	}
	s.disk.image = presentImage(next)
	return nil
}
func (s *Storage) Commit(previous filebrowser.ImageIdentity, next []byte) (filebrowser.CommitResult, error) {
	result := filebrowser.CommitResult{}
	// A fresh directory-created handle confers one attempt, consumed at entry
	// even when argument validation or a pre-creation checkpoint fails.
	s.mu.Lock()
	firstAttempt, closed := s.first, s.closed
	s.first = false
	s.mu.Unlock()
	if closed {
		return result, errors.New("closed fake storage")
	}
	if len(next) > filebrowser.MaxIndexBytes || !previous.Present && previous.SHA256 != ([32]byte{}) {
		return result, errors.New("invalid fake commit")
	}
	detached := cloneBytes(next)
	if !previous.Present {
		if !firstAttempt {
			return result, errors.New("first commit unavailable")
		}
		if e := s.checkpoint(PointFirstCreate); e != nil {
			return result, e
		}
		if e := s.publish(previous, []byte{}); e != nil {
			return result, e
		}
		result.MayHavePublished = true
		if e := s.checkpoint(PointIndexWrite); e != nil {
			return result, e
		}
		if e := s.publish(presentImage(nil).Identity, detached); e != nil {
			return result, e
		}
		for _, point := range []Point{PointIndexSync, PointIndexClose, PointDirectorySync} {
			if e := s.checkpoint(point); e != nil {
				return result, e
			}
		}
	} else {
		if !s.matches(previous) {
			return result, errors.New("fake image continuity conflict")
		}
		for _, point := range []Point{PointIndexWrite, PointIndexSync, PointIndexClose, PointBeforeRename} {
			if e := s.checkpoint(point); e != nil {
				return result, e
			}
		}
		if e := s.publish(previous, detached); e != nil {
			return result, e
		}
		result.MayHavePublished = true
		for _, point := range []Point{PointAfterRename, PointDirectorySync} {
			if e := s.checkpoint(point); e != nil {
				return result, e
			}
		}
	}
	result.Durable = true
	return result, nil
}
func validBlobID(id filebrowser.BlobID) bool {
	s := string(id)
	if !strings.HasPrefix(s, "b-") || len(s) != 34 {
		return false
	}
	for _, c := range s[2:] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func (s *Storage) CreateBlob(id filebrowser.BlobID) (filebrowser.BlobWriter, error) {
	if !validBlobID(id) {
		return nil, errors.New("invalid fake blob ID")
	}
	if e := s.checkpoint(PointCreateBlob); e != nil {
		return nil, e
	}
	s.disk.mu.Lock()
	defer s.disk.mu.Unlock()
	if _, exists := s.disk.blobs[id]; exists {
		return nil, errors.New("fake blob exists")
	}
	s.disk.serial++
	serial := s.disk.serial
	s.disk.blobs[id] = &retainedBlob{raw: []byte{}, serial: serial}
	return &blobWriter{storage: s, id: id, serial: serial}, nil
}
func (s *Storage) OpenBlob(id filebrowser.BlobID) (filebrowser.BlobReader, error) {
	if !validBlobID(id) {
		return nil, errors.New("invalid fake blob ID")
	}
	if e := s.checkpoint(PointOpenBlob); e != nil {
		return nil, e
	}
	s.disk.mu.Lock()
	b, exists := s.disk.blobs[id]
	if !exists {
		s.disk.mu.Unlock()
		return nil, errors.New("fake blob absent")
	}
	raw, serial := cloneBytes(b.raw), b.serial
	s.disk.mu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("closed fake storage")
	}
	s.readers++
	return &blobReader{storage: s, id: id, serial: serial, raw: raw, reader: bytes.NewReader(raw)}, nil
}
func (s *Storage) RemoveBlob(id filebrowser.BlobID) error {
	if !validBlobID(id) {
		return errors.New("invalid fake blob ID")
	}
	if e := s.checkpoint(PointRemove); e != nil {
		return e
	}
	s.disk.mu.Lock()
	if _, exists := s.disk.blobs[id]; !exists {
		s.disk.mu.Unlock()
		return errors.New("fake blob absent")
	}
	delete(s.disk.blobs, id)
	s.disk.mu.Unlock()
	// Visibility changed already. A sync error cannot undo unlink or release the
	// caller's metadata reservation; the fake never owns that reservation.
	return s.checkpoint(PointRemoveSync)
}

type blobReader struct {
	mu      sync.Mutex
	storage *Storage
	id      filebrowser.BlobID
	serial  uint64
	raw     []byte
	reader  *bytes.Reader
	closed  bool
}

func (r *blobReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0, io.ErrClosedPipe
	}
	if e := r.storage.check(); e != nil {
		return 0, e
	}
	return r.reader.Read(p)
}
func (r *blobReader) Seek(offset int64, whence int) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0, io.ErrClosedPipe
	}
	if e := r.storage.check(); e != nil {
		return 0, e
	}
	return r.reader.Seek(offset, whence)
}
func (r *blobReader) Verify() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return io.ErrClosedPipe
	}
	if e := r.storage.checkpoint(PointVerifyBlob); e != nil {
		return e
	}
	r.storage.disk.mu.Lock()
	defer r.storage.disk.mu.Unlock()
	b, exists := r.storage.disk.blobs[r.id]
	if !exists || b.serial != r.serial || !bytes.Equal(b.raw, r.raw) {
		return errors.New("fake blob continuity conflict")
	}
	return nil
}
func (r *blobReader) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.closed {
		r.closed = true
		r.storage.mu.Lock()
		r.storage.readers--
		r.storage.mu.Unlock()
	}
	return nil
}

type blobWriter struct {
	mu       sync.Mutex
	storage  *Storage
	id       filebrowser.BlobID
	serial   uint64
	closed   bool
	closeErr error
}

func (w *blobWriter) liveLocked() error {
	if w.closed {
		return io.ErrClosedPipe
	}
	return w.storage.check()
}
func (w *blobWriter) verifyNamed() error {
	w.storage.disk.mu.Lock()
	defer w.storage.disk.mu.Unlock()
	b, exists := w.storage.disk.blobs[w.id]
	if !exists || b.serial != w.serial {
		return errors.New("fake blob continuity conflict")
	}
	return nil
}
func (w *blobWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if e := w.liveLocked(); e != nil {
		return 0, e
	}
	if e := w.storage.checkpoint(PointWriteBlob); e != nil {
		return 0, e
	}
	w.storage.disk.mu.Lock()
	defer w.storage.disk.mu.Unlock()
	b, exists := w.storage.disk.blobs[w.id]
	if !exists || b.serial != w.serial {
		return 0, errors.New("fake blob continuity conflict")
	}
	if int64(len(p)) > w.storage.disk.fileLimit-int64(len(b.raw)) {
		return 0, errors.New("fake blob too large")
	}
	b.raw = append(b.raw, p...)
	return len(p), nil
}
func (w *blobWriter) Verify() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if e := w.liveLocked(); e != nil {
		return e
	}
	if e := w.storage.checkpoint(PointVerifyBlob); e != nil {
		return e
	}
	return w.verifyNamed()
}
func (w *blobWriter) Sync() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if e := w.liveLocked(); e != nil {
		return e
	}
	if e := w.storage.checkpoint(PointSyncBlob); e != nil {
		return e
	}
	return w.verifyNamed()
}
func (w *blobWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return w.closeErr
	}
	// Logical close is one-shot even if a custody/close/sync effect fails. The
	// original outcome is never hidden by a retry or a later successful sync.
	w.closed = true
	if err := w.storage.checkpoint(PointCloseBlob); err != nil {
		w.closeErr = err
		return err
	}
	if err := w.verifyNamed(); err != nil {
		w.closeErr = err
		return err
	}
	w.closeErr = w.storage.checkpoint(PointDirectorySync)
	return w.closeErr
}
