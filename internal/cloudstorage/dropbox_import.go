package cloudstorage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"time"
)

type dropboxImportReview struct {
	ticket, proof [32]byte
	expires       time.Time
}

func ValidateDropboxImport(items []Entry) error {
	if len(items) == 0 || len(items) > regionalExportMaxFiles {
		return ErrInvalid
	}
	seen := make(map[string]bool, len(items))
	var size int64
	for _, f := range items {
		if !dropboxID.MatchString(f.ID) || seen[f.ID] || f.Kind != KindBinary || !dropboxRevision.MatchString(f.Version) || !safeName(f.Name) || f.DocumentExport != "" || f.Bytes < 0 || f.Bytes > maxBinary {
			return ErrInvalid
		}
		seen[f.ID] = true
		size += f.Bytes
	}
	if size > regionalExportMaxBytes {
		return ErrInvalid
	}
	return nil
}
func (c *BrowserConnection) PrepareDropboxImport(owner string, proof [32]byte) (string, error) {
	if c.provider != "dropbox" {
		return "", ErrInvalid
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock()
	c.prune(now)
	lease := c.lease
	if !lease.owned(owner) || lease.reader == nil {
		return "", ErrScope
	}
	if _, ok := lease.reader.(*DropboxCatalog); !ok {
		return "", ErrScope
	}
	var raw [32]byte
	if _, e := rand.Read(raw[:]); e != nil {
		return "", ErrProvider
	}
	ticket := base64.RawURLEncoding.EncodeToString(raw[:])
	lease.dropboxImportReview = &dropboxImportReview{sha256.Sum256([]byte(ticket)), proof, now.Add(2 * time.Minute)}
	return ticket, nil
}
func (c *BrowserConnection) WithDropboxImport(ctx context.Context, owner, ticket string, proof [32]byte, items []Entry, save func(context.Context, []Download) error) error {
	if c.provider != "dropbox" || len(ticket) != 43 || save == nil || (len(items) > 0 && ValidateDropboxImport(items) != nil) {
		return ErrInvalid
	}
	c.mu.Lock()
	now := c.clock()
	c.prune(now)
	lease := c.lease
	if !lease.owned(owner) || lease.reader == nil || lease.dropboxImportReview == nil {
		c.mu.Unlock()
		return ErrScope
	}
	review := lease.dropboxImportReview
	key := sha256.Sum256([]byte(ticket))
	if subtle.ConstantTimeCompare(review.ticket[:], key[:]) != 1 {
		c.mu.Unlock()
		return ErrScope
	}
	lease.dropboxImportReview = nil
	c.mu.Unlock()
	if !now.Before(review.expires) || subtle.ConstantTimeCompare(review.proof[:], proof[:]) != 1 {
		return ErrScope
	}
	if len(items) == 0 {
		return nil
	}
	return c.withReviewedRegionalBatch(ctx, owner, items, save, lease)
}
