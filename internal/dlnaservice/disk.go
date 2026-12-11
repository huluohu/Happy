package dlnaservice

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"time"
)

// ImportResource contains an already authorized source capability, not a path.
// Import consumes and closes Reader, including on failure or cancellation. Reader
// must unblock when Close is called. Ownership/custody approval is the caller's job.
type ImportResource struct {
	ID, Title, MIME string
	Modified        time.Time
	Reader          io.ReadCloser
}
type DiskOptions struct {
	Directory string
	// OpenAnonymous provides a private writeable, already-unlinked file
	// through a caller-pinned storage capability. It is exclusive with Directory.
	// Any returned file is transferred to Import, including on error.
	OpenAnonymous func() (*os.File, error)
	MaxBytes      int64
	MaxItems      int
}
type diskEntry struct {
	meta Resource
	file *os.File
}

// DiskSnapshot stores immutable content in private anonymous temporary files.
// No source path is opened. Content is hashed while copying with bounded memory.
// Removal-while-open is required; unsupported platforms return an error, not a
// weaker named-file fallback. Close revokes existing readers and releases storage.
type DiskSnapshot struct {
	mu       sync.RWMutex
	approval string
	entries  map[string]diskEntry
	closed   bool
}

func Import(ctx context.Context, o DiskOptions, approval string, resources []ImportResource) (result *DiskSnapshot, err error) {
	resources = append([]ImportResource(nil), resources...)
	for i := range resources {
		if resources[i].Reader != nil {
			resources[i].Reader = &sourceOnce{ReadCloser: resources[i].Reader}
		}
	}
	defer func() {
		for _, r := range resources {
			if r.Reader != nil {
				_ = r.Reader.Close()
			}
		}
	}()
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("dlna_import_cancelled")
	}
	if o.MaxBytes == 0 {
		o.MaxBytes = 1 << 40
	}
	if o.MaxItems == 0 {
		o.MaxItems = 1024
	}
	if o.MaxBytes < 1 || o.MaxBytes > 1<<50 || o.MaxItems < 1 || o.MaxItems > 4096 || len(resources) > o.MaxItems || !textOK(approval, 128) {
		return nil, errors.New("dlna_invalid_import")
	}
	create := o.OpenAnonymous
	if create != nil && o.Directory != "" {
		return nil, errors.New("dlna_invalid_import")
	}
	if create == nil {
		dir, e := os.MkdirTemp(o.Directory, "happy-dlna-")
		if e != nil {
			return nil, e
		}
		defer os.Remove(dir)
		var syncDir func() error
		if runtime.GOOS == "linux" {
			directory, err := os.Open(dir)
			if err != nil {
				return nil, err
			}
			defer directory.Close()
			syncDir = directory.Sync
		}
		create = func() (*os.File, error) {
			return createDiskSpool(dir, syncDir)
		}
	}
	p := &DiskSnapshot{approval: approval, entries: map[string]diskEntry{}}
	defer func() {
		if err != nil {
			_ = p.Close()
		}
	}()
	remaining := o.MaxBytes
	for _, r := range resources {
		if r.Reader == nil {
			return nil, errors.New("dlna_import_reader_missing")
		}
		if _, ok := p.entries[r.ID]; ok {
			return nil, errors.New("dlna_duplicate_id")
		}
		if !idPattern.MatchString(r.ID) || r.ID == "0" || !textOK(r.Title, 512) || mediaMIMEs[r.MIME] == "" {
			return nil, errors.New("dlna_invalid_resource")
		}
		f, e := create()
		if e != nil {
			if f != nil {
				_ = f.Close()
			}
			return nil, e
		}
		if f == nil {
			return nil, errors.New("dlna_anonymous_storage_unavailable")
		}
		// Track the handle immediately so every later failure closes it.
		p.entries[r.ID] = diskEntry{file: f}
		stop := context.AfterFunc(ctx, func() { _ = r.Reader.Close() })
		h := sha256.New()
		n, e := io.Copy(io.MultiWriter(f, h), io.LimitReader(&contextReader{ctx: ctx, Reader: r.Reader}, remaining+1))
		stop()
		_ = r.Reader.Close()
		if e != nil {
			return nil, e
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if n > remaining {
			return nil, errors.New("dlna_import_budget")
		}
		remaining -= n
		sum := fmt.Sprintf("%x", h.Sum(nil))
		meta := Resource{ID: r.ID, Version: sum, Title: r.Title, MIME: r.MIME, Size: n, ETag: sum, Modified: r.Modified.UTC()}
		if meta.Modified.Year() < 1 || meta.Modified.Year() > 9999 {
			return nil, errors.New("dlna_invalid_modified")
		}
		p.entries[r.ID] = diskEntry{meta: meta, file: f}
	}
	return p, nil
}

// On Linux persist removal before Import can write media. The new private
// directory need not survive; if it does, its synced contents omit this name.
// Other platforms retain their existing unlink-before-write behavior without
// a new durability claim. Windows FlushFileBuffers requires a writable handle.
func createDiskSpool(dir string, syncDir func() error) (*os.File, error) {
	f, err := os.CreateTemp(dir, "media-")
	if err != nil {
		return nil, err
	}
	if err = os.Remove(f.Name()); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return nil, fmt.Errorf("dlna_anonymous_storage_unavailable: %w", err)
	}
	if syncDir != nil {
		if err = syncDir(); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("dlna_anonymous_storage_unavailable: %w", err)
		}
	}
	return f, nil
}

type contextReader struct {
	ctx context.Context
	io.Reader
}

func (r *contextReader) Read(b []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.Reader.Read(b)
}
func (p *DiskSnapshot) Snapshot(ctx context.Context) (Snapshot, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if ctx == nil || ctx.Err() != nil || p.closed {
		return Snapshot{}, errors.New("dlna_snapshot_unavailable")
	}
	s := Snapshot{ApprovalID: p.approval, Resources: []Resource{}}
	for _, e := range p.entries {
		s.Resources = append(s.Resources, e.meta)
	}
	return s, nil
}
func (p *DiskSnapshot) Open(ctx context.Context, id, version string) (ReadSeekCloser, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if ctx == nil || ctx.Err() != nil || p.closed {
		return nil, errors.New("dlna_snapshot_unavailable")
	}
	e, ok := p.entries[id]
	if !ok || e.meta.Version != version {
		return nil, errors.New("dlna_media_unavailable")
	}
	r := &diskReader{ctx: ctx, provider: p, section: io.NewSectionReader(e.file, 0, e.meta.Size)}
	return r, nil
}
func (p *DiskSnapshot) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	var result error
	for _, e := range p.entries {
		if err := e.file.Close(); err != nil {
			result = errors.Join(result, err)
		}
	}
	p.entries = nil
	return result
}

type diskReader struct {
	mu       sync.Mutex
	ctx      context.Context
	provider *DiskSnapshot
	section  *io.SectionReader
	closed   bool
}

func (r *diskReader) Read(b []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.provider.mu.RLock()
	defer r.provider.mu.RUnlock()
	if r.closed || r.provider.closed {
		return 0, os.ErrClosed
	}
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.section.Read(b)
}
func (r *diskReader) Seek(off int64, whence int) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.provider.mu.RLock()
	defer r.provider.mu.RUnlock()
	if r.closed || r.provider.closed {
		return 0, os.ErrClosed
	}
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.section.Seek(off, whence)
}
func (r *diskReader) Close() error { r.mu.Lock(); defer r.mu.Unlock(); r.closed = true; return nil }

// A source capability is consumed exactly once, even when context cancellation
// races successful copy or error cleanup. io.Closer does not require repeatability.
type sourceOnce struct {
	io.ReadCloser
	once sync.Once
	err  error
}

func (r *sourceOnce) Close() error { r.once.Do(func() { r.err = r.ReadCloser.Close() }); return r.err }
