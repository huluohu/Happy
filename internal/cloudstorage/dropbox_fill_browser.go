package cloudstorage

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"time"
)

type dropboxBrowserFill struct {
	read, write *dropboxConsent
	fence       dropboxAttemptFence
}

func NewDropboxFillBrowser(id, secret, origin, folder, journal string, audited ...http.RoundTripper) (*BrowserConnection, error) {
	base, e := httpsOrigin(origin)
	if e != nil || len(audited) > 1 {
		return nil, ErrInvalid
	}
	c, e := NewDropboxBrowser(id, secret, base+dropboxCallback, folder, audited...)
	if e != nil {
		return nil, e
	}
	var tr http.RoundTripper
	if len(audited) == 1 {
		tr = audited[0]
	}
	read, e := newDropboxConsent(id, secret, base+dropboxCallback, dropboxToken, tr)
	if e != nil {
		return nil, e
	}
	writer, e := newDropboxWriteConsent(id, secret, base+"/api/cloud-storage/dropbox/write/oauth/callback", dropboxToken, tr)
	if e != nil {
		return nil, e
	}
	fence, e := openDropboxBrowserFence(journal)
	if e != nil {
		return nil, e
	}
	c.dropbox = &dropboxBrowserFill{read, writer, fence}
	return c, nil
}

func (c *BrowserConnection) BeginDropboxWrite(owner string) (BrowserStart, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock()
	c.prune(now)
	l := c.lease
	if c.dropbox == nil || !l.owned(owner) || l.reader == nil || l.dropBusy || !dropboxUserAccount.MatchString(l.dropRead.account) {
		return BrowserStart{}, ErrScope
	}
	if l.dropPending != nil {
		l.dropPending.cancel()
	}
	l.dropWrite = dropboxAccountGrant{}
	l.dropReview.erase()
	l.dropReview = nil
	u, p, e := c.dropbox.write.begin(owner, now)
	if e != nil {
		return BrowserStart{}, e
	}
	l.dropPending = p
	return BrowserStart{URL: u, Folder: c.folder}, nil
}
func (c *BrowserConnection) CompleteDropboxWrite(ctx context.Context, owner, state, code string) error {
	c.mu.Lock()
	now := c.clock()
	c.prune(now)
	l := c.lease
	if c.dropbox == nil || !l.owned(owner) || l.reader == nil || l.dropBusy || l.dropPending == nil {
		c.mu.Unlock()
		return ErrScope
	}
	p := l.dropPending
	c.mu.Unlock()
	ctx, finish := browserOperation(ctx, l.ctx)
	defer finish()
	grant, e := c.dropbox.write.exchangeAccount(ctx, p, owner, state, code, now)
	if e != nil {
		return e
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lease != l || l.dropPending != p || ctx.Err() != nil || !c.clock().Before(l.expires) || !validDropboxWritePair(l.dropRead, grant, c.clock()) {
		return ErrScope
	}
	l.dropPending = nil
	l.dropWrite = grant
	return nil
}
func (c *BrowserConnection) dropboxWork(owner string) (*browserLease, *DropboxCatalog, error) {
	c.prune(c.clock())
	l := c.lease
	if c.dropbox == nil || !l.owned(owner) || l.dropBusy || !validDropboxWritePair(l.dropRead, l.dropWrite, c.clock()) {
		return nil, nil, ErrScope
	}
	r, ok := l.reader.(*DropboxCatalog)
	if !ok {
		return nil, nil, ErrScope
	}
	return l, r, nil
}
func (c *BrowserConnection) releaseDropboxBusy(l *browserLease) {
	c.mu.Lock()
	defer c.mu.Unlock()
	l.dropBusy = false
}

func (c *BrowserConnection) PrepareDropboxFill(ctx context.Context, owner, source string, files []DropboxLocalFillFile, check func(context.Context) error) (DropboxFillReview, error) {
	c.mu.Lock()
	l, cat, e := c.dropboxWork(owner)
	if e != nil {
		c.mu.Unlock()
		return DropboxFillReview{}, e
	}
	l.dropBusy = true
	l.dropReview.erase()
	l.dropReview = nil
	c.mu.Unlock()
	defer c.releaseDropboxBusy(l)
	ctx, finish := browserOperation(ctx, l.ctx)
	defer finish()
	p, e := cat.prepareDropboxFill(ctx, source, files, check)
	if e != nil {
		return DropboxFillReview{}, e
	}
	var random [32]byte
	if _, e = rand.Read(random[:]); e != nil {
		p.erase()
		return DropboxFillReview{}, ErrProvider
	}
	p.reviewID = base64.RawURLEncoding.EncodeToString(random[:])
	p.expires = c.clock().Add(3 * time.Minute)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lease != l || ctx.Err() != nil || !c.clock().Before(l.expires) || !validDropboxWritePair(l.dropRead, l.dropWrite, c.clock()) {
		p.erase()
		return DropboxFillReview{}, ErrScope
	}
	l.dropReview = p
	return DropboxFillReview{p.reviewID, p.source, c.folder, append([]DropboxFillRow(nil), p.rows...)}, nil
}

func (c *BrowserConnection) CommitDropboxFill(ctx context.Context, owner, id string) ([]DropboxFillRow, error) {
	c.mu.Lock()
	l, cat, e := c.dropboxWork(owner)
	if e != nil {
		c.mu.Unlock()
		return nil, e
	}
	p := l.dropReview
	if p == nil || len(id) != 43 || subtle.ConstantTimeCompare([]byte(id), []byte(p.reviewID)) != 1 || !c.clock().Before(p.expires) {
		c.mu.Unlock()
		return nil, ErrInvalid
	}
	l.dropReview = nil
	l.dropBusy = true
	read, writer := l.dropRead, l.dropWrite
	c.mu.Unlock()
	defer c.releaseDropboxBusy(l)
	defer p.erase()
	ctx, finish := browserOperation(ctx, l.ctx)
	defer finish()
	check := func(ctx context.Context) error {
		if p.check == nil || p.check(ctx) != nil {
			return ErrScope
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.lease != l || !c.clock().Before(l.expires) || l.dropWrite != writer {
			return ErrScope
		}
		return nil
	}
	return cat.executeDropboxFill(ctx, p, read, writer, c.dropbox.fence, check, c.clock)
}
func (c *BrowserConnection) CancelDropboxFill(owner, id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	l, _, e := c.dropboxWork(owner)
	if e != nil {
		return e
	}
	if l.dropReview == nil || len(id) != 43 || subtle.ConstantTimeCompare([]byte(id), []byte(l.dropReview.reviewID)) != 1 {
		return ErrInvalid
	}
	l.dropReview.erase()
	l.dropReview = nil
	return nil
}
