package cloudstorage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"sync/atomic"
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
		if e != nil || id == 0 || strconv.FormatUint(id, 10) != f.ID || seen[f.ID] || !validBaiduCatalogVersion(f.Version) || f.Kind != KindBinary ||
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

// Only a digest of the last preview remains on the original reader lease.
// A new preview retires an unsubmitted one, not an in-flight receipt.
type baiduBatchApproval struct {
	ticket, proof [32]byte
	expires       time.Time
}

func (r *ReviewedBaiduImport) PrepareBatch(proof [32]byte) (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", ErrProvider
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	r.c.mu.Lock()
	defer r.c.mu.Unlock()
	if !r.currentLocked() {
		return "", ErrScope
	}
	r.lease.baiduImportBatch = &baiduBatchApproval{sha256.Sum256([]byte(token)), proof, minTimeBaidu(r.lease.expires, r.c.clock().Add(2*time.Minute))}
	return token, nil
}

type ReviewedBaiduBatch struct {
	source *ReviewedBaiduImport
	used   atomic.Bool
}

// Claim before opening the destination, so restoring a replaced library
// cannot make a rejected confirmation reusable.
func (r *ReviewedBaiduImport) ClaimBatch(token string, proof [32]byte) (*ReviewedBaiduBatch, error) {
	r.c.mu.Lock()
	defer r.c.mu.Unlock()
	if !r.currentLocked() || len(token) != 43 {
		return nil, ErrScope
	}
	approval := r.lease.baiduImportBatch
	key := sha256.Sum256([]byte(token))
	if approval == nil || subtle.ConstantTimeCompare(approval.ticket[:], key[:]) != 1 {
		return nil, ErrScope
	}
	r.lease.baiduImportBatch = nil
	if !r.c.clock().Before(approval.expires) || subtle.ConstantTimeCompare(approval.proof[:], proof[:]) != 1 {
		return nil, ErrScope
	}
	return &ReviewedBaiduBatch{source: r}, nil
}

func (batch *ReviewedBaiduBatch) Read(ctx context.Context, selected []Entry, save func(context.Context, []Download, BaiduImportPublish) error) error {
	if batch == nil || batch.source == nil || save == nil || !batch.used.CompareAndSwap(false, true) {
		return ErrScope
	}
	if err := ValidateBaiduBatch(selected); err != nil {
		return err
	}
	r := batch.source
	return r.c.withReviewedRegionalBatch(ctx, r.owner, selected, func(call context.Context, files []Download) error {
		// Only terminal metadata commits hold the lease lock. Never keep
		// publication open after the synchronous writer has returned.
		remaining := len(files)
		defer func() { r.c.mu.Lock(); remaining = 0; r.c.mu.Unlock() }()
		return save(call, files, func(commit func() error) error {
			r.c.mu.Lock()
			defer r.c.mu.Unlock()
			if remaining == 0 || commit == nil || call.Err() != nil || !r.currentLocked() {
				return ErrScope
			}
			remaining--
			return commit()
		})
	}, r.lease)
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
	roster := func() (map[string]Entry, error) {
		cat, e := r.List(ctx)
		if e != nil || cat.Coverage != AuthorizedSubset {
			return nil, ErrIncomplete
		}
		indexed := make(map[string]Entry, len(cat.Entries))
		for _, f := range cat.Entries {
			if _, exists := indexed[f.ID]; exists {
				return nil, ErrIncomplete
			}
			indexed[f.ID] = f
		}
		return indexed, nil
	}
	indexed, e := roster()
	if e != nil {
		return e
	}
	files := make([]Download, len(selected))
	defer func() {
		for _, f := range files {
			clear(f.Data)
		}
	}()
	haveBody := false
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
			data, e = downloadCatalogSelection(ctx, r, entry)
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
		haveBody = true
	}
	// A Baidu byte response is bound to an object ID, not to that object's
	// current membership in the authorized folder. Recheck after reading
	// all bodies and before calling the local writer.
	if c.provider == "baidu" && haveBody {
		current, e := roster()
		if e != nil {
			return e
		}
		for i, f := range files {
			if f.Entry.ID != "" && current[f.Entry.ID] != f.Entry {
				clear(f.Data)
				files[i] = Download{}
			}
		}
	}
	if ctx.Err() != nil {
		return ErrScope
	}
	return save(ctx, files)
}
