package cloudstorage

import (
	"context"
	"net/http"
	"time"
)

// NewBaiduDirectoryBrowser is an explicit same-device profile; it never
// silently changes an existing remote HTTPS profile and performs no I/O.
func NewBaiduDirectoryBrowser(id, secret, callback, folder string, audited ...http.RoundTripper) (*BrowserConnection, error) {
	return newBaiduDirectoryBrowser(id, secret, callback, folder, "", audited...)
}

// NewBaiduRelayedDirectoryBrowser accepts only a private Linux callback socket.
func NewBaiduRelayedDirectoryBrowser(id, secret, callback, folder, relayDir string, audited ...http.RoundTripper) (*BrowserConnection, error) {
	u, _, err := fixedBaiduLoopback(callback)
	if err != nil || u.Hostname() != "127.0.0.1" || !validBaiduRelayDir(relayDir) {
		return nil, ErrInvalid
	}
	return newBaiduDirectoryBrowser(id, secret, callback, folder, relayDir, audited...)
}

func newBaiduDirectoryBrowser(id, secret, callback, folder, relayDir string, audited ...http.RoundTripper) (*BrowserConnection, error) {
	if len(audited) > 1 {
		return nil, ErrInvalid
	}
	var tr http.RoundTripper
	if len(audited) == 1 {
		tr = audited[0]
	}
	if _, _, e := fixedBaiduLoopback(callback); e != nil {
		return nil, e
	}
	if !providerID.MatchString(id) || len(secret) > 4096 || !bearer.MatchString(secret) {
		return nil, ErrInvalid
	}
	reader := func(token string) (BinaryReader, error) {
		return newBaiduApprovedCatalog(baiduAPIOrigin, folder, token, tr)
	}
	if _, e := reader("validation"); e != nil {
		return nil, e
	}
	cfg := baiduDirectoryConfig{clientID: id, secret: secret, callback: callback, folder: folder, relayDir: relayDir}
	return &BrowserConnection{
		provider: "baidu", folder: folder, clock: time.Now, reader: reader, baiduDirectoryApp: id,
		openDirectory: func(ctx context.Context, owner string) (*baiduDirectorySession, error) {
			return newBaiduDirectorySession(ctx, cfg, owner, tr)
		},
	}, nil
}

func (c *BrowserConnection) FinishDirectory(ctx context.Context, owner string) error {
	if c.openDirectory == nil || ctx.Err() != nil {
		return ErrInvalid
	}
	c.mu.Lock()
	c.prune(c.clock())
	l := c.lease
	if !l.owned(owner) || l.directoryPending == nil || l.directoryBusy || len(l.directoryPending.codes) != 1 {
		c.mu.Unlock()
		return ErrScope
	}
	pending := l.directoryPending
	l.directoryBusy = true
	c.mu.Unlock()
	abort := context.AfterFunc(ctx, pending.cancel)
	defer abort()
	grant, e := pending.wait()
	var reader BinaryReader
	if e == nil {
		reader, e = c.reader(grant.token)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lease != l || ctx.Err() != nil || l.ctx.Err() != nil || !c.clock().Before(l.expires) {
		if c.lease == l {
			c.clear()
		}
		return ErrScope
	}
	if e != nil || !c.clock().Before(grant.expires) {
		c.clear()
		return ErrScope
	}
	l.directoryPending = nil
	l.directoryBusy = false
	l.reader = reader
	l.expires = c.clock().Add(30 * time.Minute)
	if grant.expires.Before(l.expires) {
		l.expires = grant.expires
	}
	return nil
}
