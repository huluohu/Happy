package cloudstorage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"strconv"
	"time"
)

func ValidateGoogleImport(selected []Entry) error {
	if len(selected) == 0 || len(selected) > regionalExportMaxFiles {
		return ErrInvalid
	}
	seen := map[string]bool{}
	var total int64
	for _, f := range selected {
		v, e := strconv.ParseInt(f.Version, 10, 64)
		if !providerID.MatchString(f.ID) || f.ID == "root" || seen[f.ID] || e != nil || v < 1 || strconv.FormatInt(v, 10) != f.Version ||
			!safeName(f.Name) || f.Kind != KindBinary || f.Bytes < 0 || f.Bytes > maxBinary {
			return ErrInvalid
		}
		seen[f.ID] = true
		total += f.Bytes
	}
	if total > regionalExportMaxBytes {
		return ErrInvalid
	}
	return nil
}

func (c *BrowserConnection) googleImportLease(owner, selection string, selected []Entry) (*browserLease, error) {
	if c.provider != "google" || ValidateGoogleImport(selected) != nil {
		return nil, ErrInvalid
	}
	l := c.lease
	if !l.owned(owner) || l.reader == nil || l.googleImportTicket == "" ||
		(selection != "" && subtle.ConstantTimeCompare([]byte(selection), []byte(l.googleImportTicket)) != 1) {
		return nil, ErrScope
	}
	for _, f := range selected {
		if !l.googleImportIDs[f.ID] {
			return nil, ErrScope
		}
	}
	return l, nil
}

func (c *BrowserConnection) GoogleImportSelection(owner string, selected []Entry) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(c.clock())
	l, e := c.googleImportLease(owner, "", selected)
	if e != nil {
		return "", e
	}
	return l.googleImportTicket, nil
}

type googleImportReview struct {
	ticket, digest [32]byte
	expires        time.Time
}

func (c *BrowserConnection) PrepareGoogleImportReview(owner, selection string, selected []Entry, digest [32]byte) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock()
	c.prune(now)
	if selection == "" {
		return "", ErrInvalid
	}
	l, e := c.googleImportLease(owner, selection, selected)
	if e != nil {
		return "", e
	}
	var raw [32]byte
	if _, e = rand.Read(raw[:]); e != nil {
		return "", ErrProvider
	}
	ticket := base64.RawURLEncoding.EncodeToString(raw[:])
	l.googleImportReview = &googleImportReview{sha256.Sum256([]byte(ticket)), digest, now.Add(2 * time.Minute)}
	return ticket, nil
}
func (c *BrowserConnection) ConfirmGoogleImportReview(owner string, selected []Entry, digest [32]byte, ticket string) (string, error) {
	if len(ticket) != 43 {
		return "", ErrInvalid
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock()
	c.prune(now)
	l, e := c.googleImportLease(owner, "", selected)
	if e != nil {
		return "", e
	}
	r := l.googleImportReview
	received := sha256.Sum256([]byte(ticket))
	if r == nil || !now.Before(r.expires) || subtle.ConstantTimeCompare(r.ticket[:], received[:]) != 1 {
		return "", ErrScope
	}
	l.googleImportReview = nil
	if subtle.ConstantTimeCompare(r.digest[:], digest[:]) != 1 {
		return "", ErrScope
	}
	return l.googleImportTicket, nil
}

func (c *BrowserConnection) WithGoogleImport(ctx context.Context, owner, selection string, selected []Entry, save func(context.Context, []Download) error) error {
	if selection == "" || save == nil {
		return ErrInvalid
	}
	if !c.archiveBusy.CompareAndSwap(false, true) {
		return ErrIncomplete
	}
	defer c.archiveBusy.Store(false)
	c.mu.Lock()
	c.prune(c.clock())
	l, e := c.googleImportLease(owner, selection, selected)
	if e != nil {
		c.mu.Unlock()
		return e
	}
	reader, ok := l.reader.(*GooglePickerCatalog)
	remaining := l.expires.Sub(c.clock())
	c.mu.Unlock()
	if !ok {
		return ErrScope
	}
	if remaining > 70*time.Second {
		remaining = 70 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()
	ctx, done := browserOperation(ctx, l.ctx)
	defer done()
	files := make([]Download, len(selected))
	defer func() {
		for _, f := range files {
			clear(f.Data)
		}
	}()
	for i, f := range selected {
		if ctx.Err() != nil {
			return ErrScope
		}
		verified, e := reader.downloadApproved(ctx, f.ID, &f)
		if e == nil {
			files[i] = verified
		} else {
			clear(verified.Data)
		}
	}
	if ctx.Err() != nil {
		return ErrScope
	}
	return save(ctx, files)
}
