package core

import (
	"context"
	"errors"
	"happy.local/happy/internal/dlnaservice"
	"happy.local/happy/internal/filebrowser"
	"io"
	"path/filepath"
	"sync"
)

const fileDLNAMaxSelections = 8

// No resolver supplied by a request or plugin is accepted: this adapter resolves
// only explicitly selected IDs through the existing filebrowser owner/version ACL.
func (g *Gateway) prepareDLNAOwned(ctx context.Context, p Principal, selected []DLNASelection, shareID string) (*dlnaservice.DiskSnapshot, error) {
	if !validDLNASelections(selected) {
		return nil, fail("dlna_resources_invalid")
	}
	access, e := g.AcquireFileAccess(p)
	if e != nil {
		return nil, e
	}
	defer access.Close()
	store, e := g.currentFileBrowser()
	if e != nil {
		return nil, e
	}
	imports := []dlnaservice.ImportResource{}
	var total int64
	for _, selection := range selected {
		item, e := store.DownloadItem(access, filebrowser.DownloadRequest{FileID: selection.FileID, Revision: selection.Revision, SHA256: selection.SHA256})
		if e != nil {
			for _, v := range imports {
				v.Reader.Close()
			}
			return nil, e
		}
		total += item.Bytes
		reader := &dlnaOwnedReader{ctx: ctx, store: store, access: access, request: filebrowser.DownloadRequest{FileID: selection.FileID, Revision: selection.Revision, SHA256: selection.SHA256}}
		imports = append(imports, dlnaservice.ImportResource{ID: selection.FileID, Title: selection.Title, MIME: selection.MIME, Reader: reader})
	}
	if total == 0 {
		total = 1
	}
	return dlnaservice.Import(ctx, dlnaservice.DiskOptions{Directory: filepath.Dir(g.path), MaxBytes: total, MaxItems: fileDLNAMaxSelections}, shareID, imports)
}

// Opening each download lazily preserves the filebrowser's two-transfer bound.
// Pipe closure unblocks WriteTo before Download.Close waits for its completion.
type dlnaOwnedReader struct {
	mu       sync.Mutex
	ctx      context.Context
	store    *filebrowser.Store
	access   filebrowser.Access
	request  filebrowser.DownloadRequest
	reader   *io.PipeReader
	download *filebrowser.Download
	closed   bool
}

func (r *dlnaOwnedReader) Read(b []byte) (int, error) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	if r.reader == nil {
		download, e := r.store.PrepareDownload(r.ctx, r.access, r.request)
		if e != nil {
			r.mu.Unlock()
			return 0, e
		}
		pr, pw := io.Pipe()
		r.reader = pr
		r.download = download
		go func() { _, e := download.WriteTo(pw); pw.CloseWithError(e) }()
	}
	reader := r.reader
	r.mu.Unlock()
	return reader.Read(b)
}
func (r *dlnaOwnedReader) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	reader, download := r.reader, r.download
	r.mu.Unlock()
	var result error
	if reader != nil {
		result = reader.Close()
	}
	if download != nil {
		result = errors.Join(result, download.Close())
	}
	return result
}
func (g *Gateway) checkDLNASelections(p Principal, selected []DLNASelection) (filebrowser.Access, error) {
	access, e := g.AcquireFileAccess(p)
	if e != nil {
		return nil, e
	}
	store, e := g.currentFileBrowser()
	if e != nil {
		access.Close()
		return nil, e
	}
	for _, selection := range selected {
		if _, e = store.DownloadItem(access, filebrowser.DownloadRequest{FileID: selection.FileID, Revision: selection.Revision, SHA256: selection.SHA256}); e != nil {
			access.Close()
			return nil, e
		}
	}
	return access, nil
}
