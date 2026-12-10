package core

import (
	"context"
	"errors"
	"happy.local/happy/internal/dlnaservice"
	"happy.local/happy/internal/filebrowser"
	"io"
	"path/filepath"
	"sync"
	"syscall"
)

const fileDLNAMaxSelections = 8

// No resolver supplied by a request or plugin is accepted: this adapter resolves
// only explicitly selected IDs through the existing filebrowser owner/version ACL.
func (g *Gateway) prepareDLNAOwned(ctx context.Context, p Principal, selected []DLNASelection, scope *DLNAFolderScope, shareID string) (dlnaPreparedCopy, error) {
	if !validDLNASelections(selected) || !validDLNAFolderScope(scope, selected) {
		return dlnaPreparedCopy{}, fail("dlna_resources_invalid")
	}
	// A single in-flight copy per Gateway. Pending and active snapshots have
	// already charged the filesystem by the time the next preview samples it.
	// Do not hold the management/state mutex while reading or copying media.
	select {
	case g.dlna.importSlot <- struct{}{}:
	case <-ctx.Done():
		return dlnaPreparedCopy{}, ctx.Err()
	}
	defer func() { <-g.dlna.importSlot }()
	if err := ctx.Err(); err != nil {
		return dlnaPreparedCopy{}, err
	}
	if selected[0].FolderID != "" {
		return g.prepareDLNAFolder(ctx, p, selected, scope, shareID)
	}
	access, e := g.AcquireFileAccess(p)
	if e != nil {
		return dlnaPreparedCopy{}, e
	}
	defer access.Close()
	store, e := g.currentFileBrowser()
	if e != nil {
		return dlnaPreparedCopy{}, e
	}
	snapshot, e := g.importDLNAOwned(ctx, selected, shareID, nil, func(sel DLNASelection) (filebrowser.Item, error) {
		return store.DownloadItem(access, filebrowser.DownloadRequest{FileID: sel.FileID, Revision: sel.Revision, SHA256: sel.SHA256})
	}, func(req filebrowser.DownloadRequest) (*filebrowser.Download, error) {
		return store.PrepareDownload(ctx, access, req)
	})
	return dlnaPreparedCopy{snapshot: snapshot}, e
}

func (g *Gateway) importDLNAOwned(ctx context.Context, selected []DLNASelection, shareID string, spool dlnaMountedSpool,
	metadata func(DLNASelection) (filebrowser.Item, error), open func(filebrowser.DownloadRequest) (*filebrowser.Download, error)) (*dlnaservice.DiskSnapshot, error) {
	imports := []dlnaservice.ImportResource{}
	var total int64
	for _, selection := range selected {
		item, e := metadata(selection)
		if e != nil {
			return nil, e
		}
		total += item.Bytes
		reader := &dlnaOwnedReader{open: open, request: filebrowser.DownloadRequest{FileID: selection.FileID, Revision: selection.Revision, SHA256: selection.SHA256}}
		imports = append(imports, dlnaservice.ImportResource{ID: selection.FileID, Title: selection.Title, MIME: selection.MIME, Reader: reader})
	}
	if total == 0 {
		total = 1
	}
	if selected[0].FolderID != "" && total > folderDLNAMaxBytes {
		return nil, fail("dlna_resources_invalid")
	}
	estimated := uint64(total) + dlnaSpoolAllowance
	appEstimate := estimated
	if spool != nil && !spool.sharesAppDevice() {
		appEstimate = 0
	}
	if err := g.checkDLNASpoolHeadroom(appEstimate); err != nil {
		return nil, err
	}
	options := dlnaservice.DiskOptions{Directory: filepath.Dir(g.path), MaxBytes: total,
		MaxItems: fileDLNASelectionLimit(selected[0].FolderID)}
	if spool != nil {
		if err := spool.requireRoom(estimated); err != nil {
			return nil, err
		}
		options.Directory = ""
		options.OpenAnonymous = spool.openAnonymous
	}
	provider, err := dlnaservice.Import(ctx, options, shareID, imports)
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		if spool != nil {
			return nil, fail("dlna_media_space_low")
		}
		return nil, fail("dlna_state_space_low")
	}
	if errors.Is(err, syscall.EROFS) {
		if spool != nil {
			return nil, fail("dlna_media_space_unavailable")
		}
		return nil, fail("dlna_state_space_unavailable")
	}
	if err != nil {
		return nil, err
	}
	if err = g.checkDLNASpoolHeadroom(0); err != nil {
		_ = provider.Close()
		return nil, err
	}
	if spool != nil {
		if err = spool.requireRoom(0); err != nil {
			_ = provider.Close()
			return nil, err
		}
	}
	return provider, nil
}

// Opening each download lazily preserves the filebrowser's two-transfer bound.
// Pipe closure unblocks WriteTo before Download.Close waits for its completion.
type dlnaOwnedReader struct {
	mu       sync.Mutex
	open     func(filebrowser.DownloadRequest) (*filebrowser.Download, error)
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
		download, e := r.open(r.request)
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
