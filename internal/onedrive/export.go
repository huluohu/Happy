package onedrive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

type folderExportReader struct {
	client   *Client
	folder   string
	selected map[string]cloudstorage.Entry
}

func (r folderExportReader) Features() cloudstorage.Features {
	return cloudstorage.Features{Catalog: true, VerifiedBinaryDownload: true}
}
func (r folderExportReader) List(ctx context.Context) (cloudstorage.Catalog, error) {
	entries, e := r.client.List(ctx, r.folder)
	if e != nil {
		return cloudstorage.Catalog{}, e
	}
	out := cloudstorage.Catalog{Coverage: cloudstorage.AuthorizedSubset}
	for _, f := range entries {
		if _, wanted := r.selected[f.ID]; !wanted || f.Folder || f.Revision == "" {
			continue
		}
		out.Entries = append(out.Entries, cloudstorage.Entry{ID: f.ID, Name: f.Name, Kind: cloudstorage.KindBinary, Version: f.Revision, Bytes: f.Size})
	}
	return out, nil
}
func (r folderExportReader) Download(ctx context.Context, id string) (cloudstorage.Download, error) {
	wanted, ok := r.selected[id]
	if !ok {
		return cloudstorage.Download{}, ErrOutsideFolder
	}
	file, e := r.client.downloadChecked(ctx, id, r.folder, wanted.Version)
	if e != nil {
		return cloudstorage.Download{}, e
	}
	if file.Name != wanted.Name || int64(len(file.Bytes)) != wanted.Bytes {
		return cloudstorage.Download{}, ErrChanged
	}
	digest := sha256.Sum256(file.Bytes)
	return cloudstorage.Download{Entry: wanted, Data: file.Bytes, SHA256: hex.EncodeToString(digest[:])}, nil
}

// ExportFolder keeps the whole archive inside the same live read grant. A
// changed version or parent, revoked grant, or failed member discards it.
func (c *Connection) ExportFolder(ctx context.Context, owner, folder string, entries []Entry) (cloudstorage.BrowserArchive, error) {
	if !c.exportBusy.CompareAndSwap(false, true) {
		return cloudstorage.BrowserArchive{}, ErrConnectionBusy
	}
	defer c.exportBusy.Store(false)
	g, e := c.current(owner)
	if e != nil {
		return cloudstorage.BrowserArchive{}, e
	}
	if folder == "" {
		folder = g.client.folder
	}
	if !idPattern.MatchString(folder) || len(entries) == 0 || len(entries) > 8 {
		return cloudstorage.BrowserArchive{}, ErrLimit
	}
	selected := make(map[string]cloudstorage.Entry, len(entries))
	wanted := make([]cloudstorage.Entry, 0, len(entries))
	for _, f := range entries {
		revision, decodeErr := hex.DecodeString(f.Revision)
		if !idPattern.MatchString(f.ID) || f.Folder || decodeErr != nil || len(revision) != sha256.Size || hex.EncodeToString(revision) != f.Revision {
			return cloudstorage.BrowserArchive{}, ErrChanged
		}
		item := cloudstorage.Entry{ID: f.ID, Name: f.Name, Kind: cloudstorage.KindBinary, Version: f.Revision, Bytes: f.Size}
		wanted = append(wanted, item)
		selected[f.ID] = item
	}
	call, cancel := context.WithTimeout(ctx, 75*time.Second)
	stop := context.AfterFunc(g.ctx, cancel)
	defer func() { stop(); cancel() }()
	if g.ctx.Err() != nil {
		cancel()
	}
	archive, e := cloudstorage.AssembleReadArchive(call, folderExportReader{g.client, folder, selected}, wanted)
	if !c.stillConnected(g) {
		return cloudstorage.BrowserArchive{}, ErrDisconnected
	}
	if e != nil {
		if errors.Is(e, cloudstorage.ErrInvalid) {
			return cloudstorage.BrowserArchive{}, ErrLimit
		}
		if errors.Is(e, cloudstorage.ErrScope) {
			return cloudstorage.BrowserArchive{}, ErrChanged
		}
		return cloudstorage.BrowserArchive{}, e
	}
	if call.Err() != nil {
		return cloudstorage.BrowserArchive{}, ErrChanged
	}
	return archive, nil
}
