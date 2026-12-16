package cloudstorage

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"time"
)

const Reference115UploadLimit = maxBinary

type reference115Review struct {
	nonce   string
	attempt reference115Attempt
	expires time.Time
}

func (c *Reference115) writerCurrent() bool { return c.journal != nil && c.journal.current() }

func (c *Reference115) Status(owner string) BrowserStatus {
	status := c.BrowserConnection.Status(owner)
	status.Reference115Write = c.writerCurrent()
	return status
}
func (c *Reference115) Prepare115Upload(ctx context.Context, owner, name, digest string, size int) (string, error) {
	if !c.writerCurrent() {
		return "", ErrScope
	}
	var random [16]byte
	if _, e := rand.Read(random[:]); e != nil {
		return "", ErrProvider
	}
	a := reference115Attempt{hex.EncodeToString(random[:]), c.folder, name, size, digest}
	if !a.valid() {
		return "", ErrInvalid
	}
	// One draft per current lease; a new review invalidates a previous one.
	c.mu.Lock()
	l := c.lease
	if !l.owned(owner) || l.reader == nil || !c.clock().Before(l.expires) {
		c.mu.Unlock()
		return "", ErrScope
	}
	l.reference115Review = nil
	c.mu.Unlock()
	err := c.ownedCall(ctx, owner, func(call context.Context, r BinaryReader) error {
		if !c.writerCurrent() {
			return ErrScope
		}
		view, e := r.List(call)
		if e != nil {
			return e
		}
		for _, row := range view.Entries {
			if baiduCompareKey(row.Name) == baiduCompareKey(name) {
				return err115DirectoryNameConflict
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	var nonce [32]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return "", ErrProvider
	}
	wire := base64.RawURLEncoding.EncodeToString(nonce[:])
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lease != l || !c.clock().Before(l.expires) || ctx.Err() != nil {
		return "", ErrScope
	}
	l.reference115Review = &reference115Review{wire, a, c.clock().Add(2 * time.Minute)}
	return wire, nil
}
func (c *Reference115) Commit115Upload(ctx context.Context, owner, nonce string, data []byte, active func() bool) (out Reference115WriteResult, err error) {
	if !c.writerCurrent() || len(nonce) != 43 || active == nil || !active() || !c.archiveBusy.CompareAndSwap(false, true) {
		return out, ErrScope
	}
	defer c.archiveBusy.Store(false)
	c.mu.Lock()
	l := c.lease
	if !l.owned(owner) || l.reference115Review == nil || !c.clock().Before(l.reference115Review.expires) ||
		subtle.ConstantTimeCompare([]byte(nonce), []byte(l.reference115Review.nonce)) != 1 {
		c.mu.Unlock()
		return out, ErrScope
	}
	review := l.reference115Review
	l.reference115Review = nil
	c.mu.Unlock()
	err = c.ownedCall(ctx, owner, func(call context.Context, r BinaryReader) error {
		read, ok := r.(*reference115Read)
		if !ok || !active() {
			return ErrScope
		}
		c.mu.Lock()
		same := c.lease == l
		c.mu.Unlock()
		if !same || call.Err() != nil {
			return ErrScope
		}
		out = runReference115Create(call, c.journal, reference115WriteHTTP{r: read, active: func() bool { return active() && c.writerCurrent() }}, review.attempt, data)
		return nil
	})
	return
}
func (c *Reference115) Check115Upload(ctx context.Context, owner, name string) (out Reference115WriteResult, err error) {
	if !c.writerCurrent() || !reference115ValidName(name) {
		return out, ErrScope
	}
	err = c.ownedCall(ctx, owner, func(call context.Context, r BinaryReader) error {
		read, ok := r.(*reference115Read)
		if !ok {
			return ErrScope
		}
		// Retire only this exact lease when its Bearer metadata read expires.
		// A failed ticket/download or missing original receipt stays unknown.
		var e error
		out, e = reconcileReference115Create(call, c.journal, reference115WriteHTTP{r: read, active: c.writerCurrent}, c.folder, name)
		return e
	})
	return
}
