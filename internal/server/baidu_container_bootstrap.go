package server

import (
	"crypto/subtle"
	"encoding/base64"
	"sync"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

// baiduContainerBootstrap is a volatile handoff from the reviewed, local
// operator channel to one authenticated owner session. It owns neither a
// persisted configuration nor a provider authorization. The owner must
// still review and complete the existing provider consent.
type baiduContainerBootstrap struct {
	mu      sync.Mutex
	owner   string
	ticket  string
	expires time.Time
	staged  *cloudstorage.BrowserConnection
}

func (b *baiduContainerBootstrap) begin(owner string, now time.Time) (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if owner == "" || (b.owner != "" && now.Before(b.expires)) {
		return "", false
	}
	b.staged = nil
	key := newStampKey()
	b.owner = owner
	b.ticket = base64.RawURLEncoding.EncodeToString(key[:])
	b.expires = now.Add(2 * time.Minute)
	return b.ticket, true
}

// stage accepts only a connection already constructed from validated app
// material and the admitted private setup endpoint, never input from HTTP.
func (b *baiduContainerBootstrap) stage(ticket string, c *cloudstorage.BrowserConnection, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if c == nil || len(ticket) != 43 || b.owner == "" || b.staged != nil ||
		!now.Before(b.expires) || subtle.ConstantTimeCompare([]byte(ticket), []byte(b.ticket)) != 1 {
		return false
	}
	b.ticket = ""
	b.staged = c
	return true
}

// take transfers a staged connection to the owning HTTP session exactly
// once. The lifecycle owner must separately revalidate that session and
// use the selected credential scope when connecting to the provider.
func (b *baiduContainerBootstrap) take(owner string, now time.Time) *cloudstorage.BrowserConnection {
	b.mu.Lock()
	defer b.mu.Unlock()
	if owner == "" || b.owner != owner {
		return nil
	}
	var c *cloudstorage.BrowserConnection
	if now.Before(b.expires) {
		c = b.staged
	}
	if c != nil || !now.Before(b.expires) {
		b.owner, b.ticket, b.expires, b.staged = "", "", time.Time{}, nil
	}
	return c
}

func (b *baiduContainerBootstrap) retire(owner string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if owner != "" && owner == b.owner {
		b.owner, b.ticket, b.expires, b.staged = "", "", time.Time{}, nil
	}
}
