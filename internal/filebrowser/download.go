package filebrowser

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"sync"
	"time"
)

type transfer struct {
	ctx                               context.Context
	cancel                            context.CancelFunc
	a                                 Access
	idle                              *time.Timer
	stopAccess, stopStore, stopCloser func() bool
	watchDone                         chan struct{}
	done                              chan struct{}
}

// transferDeadline is absolute; activity only refreshes the independent idle
// timer, never this bound or the original stage expiry.
func transferDeadline(now, stage, request, session time.Time) time.Time {
	deadline := now.Add(TransferTimeout)
	for _, bound := range []time.Time{stage, request, session} {
		if !bound.IsZero() && bound.Before(deadline) {
			deadline = bound
		}
	}
	return deadline
}

func (s *Store) startTransfer(ctx context.Context, a Access, expiry time.Time, closer any) (*transfer, error) {
	if ctx == nil || ctx.Err() != nil || a.Check() != nil {
		return nil, failure("files_forbidden")
	}
	requestDeadline, _ := ctx.Deadline()
	sessionDeadline, _ := a.Context().Deadline()
	deadline := transferDeadline(time.Now(), expiry, requestDeadline, sessionDeadline)
	tc, cancel := context.WithDeadline(ctx, deadline)
	t := &transfer{ctx: tc, cancel: cancel, a: a, watchDone: make(chan struct{}), done: make(chan struct{})}
	t.stopAccess = context.AfterFunc(a.Context(), cancel)
	t.stopStore = context.AfterFunc(s.ctx, cancel)
	t.idle = time.AfterFunc(IdleTimeout, cancel)
	if c, ok := closer.(io.Closer); ok {
		t.stopCloser = context.AfterFunc(tc, func() { _ = c.Close() })
	}
	s.mu.Lock()
	if s.closed || s.readBlockedLocked() || s.payloads >= MaxTransfers {
		s.mu.Unlock()
		t.idle.Stop()
		t.stopAccess()
		t.stopStore()
		if t.stopCloser != nil {
			t.stopCloser()
		}
		cancel()
		return nil, failure("files_busy")
	}
	s.payloads++
	s.mu.Unlock()
	go func() {
		defer close(t.watchDone)
		ticker := time.NewTicker(LivenessInterval)
		defer ticker.Stop()
		for {
			select {
			case <-tc.Done():
				return
			case <-ticker.C:
				if a.Check() != nil {
					cancel()
					return
				}
			}
		}
	}()
	return t, nil
}
func (t *transfer) progress() { t.idle.Reset(IdleTimeout) }
func (t *transfer) check() error {
	if t.ctx.Err() != nil {
		return failure("files_expired")
	}
	if t.a.Check() != nil {
		t.cancel()
		return failure("files_forbidden")
	}
	if t.ctx.Err() != nil {
		return failure("files_expired")
	}
	return nil
}
func (t *transfer) close() {
	t.idle.Stop()
	t.stopAccess()
	t.stopStore()
	if t.stopCloser != nil {
		t.stopCloser()
	}
	t.cancel()
	<-t.watchDone
}
func verifyPayload(ctx context.Context, r BlobReader, item Item, check func() error, progress func()) error {
	if e := r.Verify(); e != nil {
		return e
	}
	h := sha256.New()
	buf := make([]byte, CopyBufferBytes)
	var total int64
	for {
		if e := ctx.Err(); e != nil {
			return e
		}
		if check != nil {
			if e := check(); e != nil {
				return e
			}
		}
		n, e := r.Read(buf)
		if canceled := ctx.Err(); canceled != nil {
			return canceled
		}
		if n > 0 {
			total += int64(n)
			if total > item.Bytes {
				return failure("files_size")
			}
			_, _ = h.Write(buf[:n])
			// Preflight reads use the same idle budget as streaming.
			// Count verified IO, never waits or an absolute deadline.
			if progress != nil && (e == nil || e == io.EOF) {
				progress()
			}
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
		if n == 0 {
			return io.ErrNoProgress
		}
	}
	if total != item.Bytes || hex.EncodeToString(h.Sum(nil)) != item.SHA256 {
		return failure("files_storage_uncertain")
	}
	if e := r.Verify(); e != nil {
		return e
	}
	return ctx.Err()
}
func (s *Store) downloadRecord(p principal, d DownloadRequest) (diskRecord, error) {
	if !validRecord(d) {
		return diskRecord{}, failure("files_invalid")
	}
	old, e := s.current()
	if e != nil {
		return diskRecord{}, e
	}
	for _, r := range old.Records {
		if r.Item.ID == d.FileID && sameOwner(r.Owner, r.Epoch, p) {
			if r.Item.Trashed || r.Item.Revision != d.Revision || r.Item.SHA256 != d.SHA256 {
				return diskRecord{}, failure("files_conflict")
			}
			return r, nil
		}
	}
	return diskRecord{}, failure("files_not_found")
}
func (s *Store) DownloadItem(a Access, d DownloadRequest) (Item, error) {
	p, e := s.principal(a)
	if e != nil {
		return Item{}, e
	}
	r, e := s.downloadRecord(p, d)
	return r.Item, e
}

// Download owns its checked descriptor and transfer budget until Close. Item is
// header metadata for this prepared descriptor, never a separate read lease.
type Download struct {
	store           *Store
	reader          BlobReader
	record          diskRecord
	who             principal
	request         DownloadRequest
	transfer        *transfer
	mu              sync.Mutex
	started, closed bool
	running         chan struct{}
	closeOnce       sync.Once
	closeErr        error
}

func (s *Store) PrepareDownload(ctx context.Context, a Access, d DownloadRequest) (*Download, error) {
	p, e := s.principal(a)
	if e != nil {
		return nil, e
	}
	if e = s.begin(); e != nil {
		return nil, e
	}
	r, e := s.downloadRecord(p, d)
	if e != nil {
		s.end()
		return nil, e
	}
	t, e := s.startTransfer(ctx, a, time.Time{}, nil)
	if e != nil {
		s.end()
		return nil, e
	}
	fail := func(err error, reader BlobReader) (*Download, error) {
		if reader != nil {
			_ = reader.Close()
		}
		t.close()
		s.mu.Lock()
		s.payloads--
		s.mu.Unlock()
		s.end()
		return nil, err
	}
	reader, e := s.storage.OpenBlob(r.Blob)
	if e != nil {
		s.fence()
		return fail(failure("files_storage_uncertain"), nil)
	}
	if e = verifyPayload(t.ctx, reader, r.Item, t.check, t.progress); e != nil {
		if t.ctx.Err() == nil && a.Check() == nil {
			s.fence()
			e = failure("files_storage_uncertain")
		}
		return fail(e, reader)
	}
	if _, e = reader.Seek(0, io.SeekStart); e != nil {
		s.fence()
		return fail(failure("files_storage_uncertain"), reader)
	}
	if e = reader.Verify(); e != nil {
		s.fence()
		return fail(failure("files_storage_uncertain"), reader)
	}
	if _, e = s.downloadRecord(p, d); e != nil {
		return fail(e, reader)
	}
	if e = t.check(); e != nil {
		return fail(e, reader)
	}
	dl := &Download{store: s, reader: reader, record: r, who: p, request: d, transfer: t}
	s.mu.Lock()
	if s.closed || s.readBlockedLocked() {
		s.mu.Unlock()
		return fail(failure("files_storage_uncertain"), reader)
	}
	s.downloads[dl] = true
	s.mu.Unlock()
	return dl, nil
}
func (d *Download) Item() Item { return d.record.Item }
func (d *Download) WriteTo(dst io.Writer) (int64, error) {
	return d.writeSection(dst, 0, d.record.Item.Bytes, true)
}

// WriteRangeTo sends a nonempty half-open interval of the already verified
// descriptor, without reopening the pathname. It has the same single-use
// authority and lifecycle checks as an entire-file transfer.
func (d *Download) WriteRangeTo(dst io.Writer, start, end int64) (int64, error) {
	if start < 0 || end <= start || end > d.record.Item.Bytes {
		return 0, failure("files_range")
	}
	return d.writeSection(dst, start, end, start == 0 && end == d.record.Item.Bytes)
}

func (d *Download) writeSection(dst io.Writer, start, end int64, full bool) (int64, error) {
	d.mu.Lock()
	if d.closed || d.started || dst == nil {
		d.mu.Unlock()
		return 0, failure("files_conflict")
	}
	d.started = true
	done := make(chan struct{})
	d.running = done
	d.mu.Unlock()
	defer close(done)
	var stop func() bool
	if c, ok := dst.(io.Closer); ok {
		stop = context.AfterFunc(d.transfer.ctx, func() { _ = c.Close() })
		defer stop()
	}
	check := func() error {
		if e := d.transfer.check(); e != nil {
			return e
		}
		r, e := d.store.downloadRecord(d.who, d.request)
		if e != nil {
			return e
		}
		if r.Blob != d.record.Blob {
			return failure("files_storage_uncertain")
		}
		return nil
	}
	if err := check(); err != nil {
		return 0, err
	}
	if start != 0 {
		reached, err := d.reader.Seek(start, io.SeekStart)
		if err != nil || reached != start {
			d.store.fence()
			return 0, failure("files_storage_uncertain")
		}
	}
	h := sha256.New()
	buf := make([]byte, CopyBufferBytes)
	defer clear(buf)
	var total int64
	length := end - start
	for {
		if !full && total == length {
			break
		}
		if e := check(); e != nil {
			return total, e
		}
		if e := d.reader.Verify(); e != nil {
			d.store.fence()
			return total, failure("files_storage_uncertain")
		}
		limit := int64(len(buf))
		if !full {
			limit = min(limit, length-total)
		}
		n, e := d.reader.Read(buf[:limit])
		if n > 0 {
			if int64(n) > length-total || int64(n) > limit {
				d.store.fence()
				return total, failure("files_storage_uncertain")
			}
			if ce := check(); ce != nil {
				return total, ce
			}
			written, we := dst.Write(buf[:n])
			if written < 0 || written > n {
				return total, failure("files_conflict")
			}
			total += int64(written)
			if full {
				_, _ = h.Write(buf[:written])
			}
			if we != nil || written != n {
				return total, failure("files_conflict")
			}
			d.transfer.progress()
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			d.store.fence()
			return total, failure("files_storage_uncertain")
		}
		if n == 0 {
			return total, failure("files_conflict")
		}
	}
	if total != length || full && hex.EncodeToString(h.Sum(nil)) != d.record.Item.SHA256 {
		d.store.fence()
		return total, failure("files_storage_uncertain")
	}
	if e := d.reader.Verify(); e != nil {
		d.store.fence()
		return total, failure("files_storage_uncertain")
	}
	if e := check(); e != nil {
		return total, e
	}
	return total, nil
}
func (d *Download) Close() error {
	d.closeOnce.Do(func() {
		d.mu.Lock()
		d.closed = true
		running := d.running
		d.mu.Unlock()
		d.transfer.cancel()
		if running != nil {
			<-running
		}
		d.closeErr = d.reader.Close()
		d.transfer.close()
		d.store.mu.Lock()
		delete(d.store.downloads, d)
		d.store.payloads--
		d.store.mu.Unlock()
		d.store.end()
	})
	return d.closeErr
}
func (s *Store) Download(ctx context.Context, a Access, request DownloadRequest, dst io.Writer) error {
	d, e := s.PrepareDownload(ctx, a, request)
	if e != nil {
		return e
	}
	_, e = d.WriteTo(dst)
	ce := d.Close()
	if e == nil {
		e = ce
	}
	return e
}
