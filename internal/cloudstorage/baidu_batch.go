package cloudstorage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"time"
)

// ValidateBaiduBatch checks browser input before any provider operation.
func ValidateBaiduBatch(selected []Entry) error {
	if len(selected) == 0 || len(selected) > regionalExportMaxFiles {
		return ErrInvalid
	}
	seen := map[string]bool{}
	var n int64
	for _, f := range selected {
		id, e := strconv.ParseUint(f.ID, 10, 64)
		if e != nil || id == 0 || strconv.FormatUint(id, 10) != f.ID || seen[f.ID] || f.Version != "" || f.Kind != KindBinary ||
			!safeName(f.Name) || f.Bytes < 0 || f.Bytes > maxBinary {
			return ErrInvalid
		}
		seen[f.ID] = true
		n += f.Bytes
	}
	if n > regionalExportMaxBytes {
		return ErrInvalid
	}
	return nil
}

// WithBaiduBatch verifies live read access to each selected member. It returns
// empty entries for files that cannot be verified, retains none after return,
// and ties local custody work to the same active read lease.
func (c *BrowserConnection) WithBaiduBatch(ctx context.Context, session string, selected []Entry, save func(context.Context, []Download) error) error {
	if c.provider != "baidu" || save == nil {
		return ErrInvalid
	}
	if e := ValidateBaiduBatch(selected); e != nil {
		return e
	}
	return c.withReviewedRegionalBatch(ctx, session, selected, save, nil)
}

func (c *BrowserConnection) withReviewedRegionalBatch(ctx context.Context, session string, selected []Entry, save func(context.Context, []Download) error, expectedLease *browserLease) error {
	if !c.archiveBusy.CompareAndSwap(false, true) {
		return ErrIncomplete
	}
	defer c.archiveBusy.Store(false)
	c.mu.Lock()
	c.prune(c.clock())
	lease := c.lease
	if !lease.owned(session) || lease.reader == nil || expectedLease != nil && lease != expectedLease {
		c.mu.Unlock()
		return ErrScope
	}
	r, remaining := lease.reader, lease.expires.Sub(c.clock())
	c.mu.Unlock()
	if remaining > 70*time.Second {
		remaining = 70 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()
	ctx, stop := browserOperation(ctx, lease.ctx)
	defer stop()
	if ctx.Err() != nil {
		return ErrScope
	}
	cat, e := r.List(ctx)
	if e != nil || cat.Coverage != AuthorizedSubset {
		return ErrIncomplete
	}
	indexed := make(map[string]Entry, len(cat.Entries))
	for _, f := range cat.Entries {
		if _, exists := indexed[f.ID]; exists {
			return ErrIncomplete
		}
		indexed[f.ID] = f
	}
	files := make([]Download, len(selected))
	defer func() {
		for _, f := range files {
			clear(f.Data)
		}
	}()
	for i, entry := range selected {
		if ctx.Err() != nil {
			return ErrScope
		}
		if indexed[entry.ID] != entry {
			continue
		}
		var data Download
		var e error
		if d, ok := r.(*DropboxCatalog); ok {
			data, e = d.downloadExpected(ctx, entry.ID, &entry)
		} else {
			data, e = r.Download(ctx, entry.ID)
		}
		if e != nil || data.Entry != entry || int64(len(data.Data)) != entry.Bytes {
			clear(data.Data)
			continue
		}
		sum := sha256.Sum256(data.Data)
		if hex.EncodeToString(sum[:]) != data.SHA256 {
			clear(data.Data)
			continue
		}
		files[i] = data
	}
	if ctx.Err() != nil {
		return ErrScope
	}
	return save(ctx, files)
}
