package server

import (
	"crypto/subtle"
	"encoding/base64"
	"sync"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

type baiduContainerAccess uint8

const (
	baiduContainerReadOnly baiduContainerAccess = iota
	baiduContainerSync
)

type baiduContainerStaged struct {
	provider *cloudstorage.BrowserConnection
	access   baiduContainerAccess
	retire   func()
}

// baiduContainerBootstrap is a volatile handoff from the reviewed local
// operator channel to one authenticated owner session. Possession of the
// connection is neither an approval to change modes nor a provider grant.
type baiduContainerBootstrap struct {
	mu      sync.Mutex
	owner   string
	ticket  string
	expires time.Time
	access  baiduContainerAccess
	staged  *baiduContainerStaged
	timer   *time.Timer
	serial  uint64
}

const baiduContainerTicketLifetime = 2 * time.Minute

func (b *baiduContainerBootstrap) begin(owner string, now time.Time) (string, bool) {
	return b.beginAccess(owner, baiduContainerReadOnly, now)
}

func (b *baiduContainerBootstrap) beginAccess(owner string, access baiduContainerAccess, now time.Time) (string, bool) {
	if owner == "" || (access != baiduContainerReadOnly && access != baiduContainerSync) {
		return "", false
	}
	b.mu.Lock()
	if b.owner != "" && now.Before(b.expires) {
		b.mu.Unlock()
		return "", false
	}
	old := b.clearLocked()
	key := newStampKey()
	ticket := base64.RawURLEncoding.EncodeToString(key[:])
	b.owner, b.ticket, b.access, b.expires = owner, ticket, access, now.Add(baiduContainerTicketLifetime)
	if access == baiduContainerSync {
		serial := b.serial
		b.timer = time.AfterFunc(baiduContainerTicketLifetime, func() {
			b.mu.Lock()
			var stale *baiduContainerStaged
			if b.serial == serial {
				stale = b.clearLocked()
			}
			b.mu.Unlock()
			retireBaiduContainerStaged(stale)
		})
	}
	b.mu.Unlock()
	retireBaiduContainerStaged(old)
	return ticket, true
}

// stage accepts only a connection already constructed from validated app
// material and the admitted private setup endpoint, never input from HTTP.
func (b *baiduContainerBootstrap) stage(ticket string, c *cloudstorage.BrowserConnection, now time.Time) bool {
	return b.stageAccess(ticket, baiduContainerReadOnly, c, nil, now)
}

// A successful stage transfers custody to the owner's pending slot. An
// unsuccessful stage leaves cleanup to the transport that owned it.
func (b *baiduContainerBootstrap) stageAccess(ticket string, access baiduContainerAccess, c *cloudstorage.BrowserConnection, retire func(), now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if c == nil || b.access != access || (retire != nil) != (access == baiduContainerSync) ||
		len(ticket) != 43 || b.owner == "" || b.staged != nil || !now.Before(b.expires) ||
		subtle.ConstantTimeCompare([]byte(ticket), []byte(b.ticket)) != 1 {
		return false
	}
	b.ticket = ""
	b.staged = &baiduContainerStaged{provider: c, access: access, retire: retire}
	return true
}

func (b *baiduContainerBootstrap) take(owner string, now time.Time) *cloudstorage.BrowserConnection {
	if c := b.takeAccess(owner, baiduContainerReadOnly, now); c != nil {
		return c.provider
	}
	return nil
}

// takeAccess transfers the matching choice and its transport exactly once.
func (b *baiduContainerBootstrap) takeAccess(owner string, access baiduContainerAccess, now time.Time) *baiduContainerStaged {
	b.mu.Lock()
	if owner == "" || b.owner != owner || b.access != access {
		b.mu.Unlock()
		return nil
	}
	if !now.Before(b.expires) {
		stale := b.clearLocked()
		b.mu.Unlock()
		retireBaiduContainerStaged(stale)
		return nil
	}
	if b.staged == nil {
		b.mu.Unlock()
		return nil
	}
	got := b.clearLocked()
	b.mu.Unlock()
	return got
}

func (b *baiduContainerBootstrap) clearLocked() *baiduContainerStaged {
	if b.timer != nil {
		b.timer.Stop()
		b.timer = nil
	}
	b.serial++
	old := b.staged
	b.owner, b.ticket, b.expires, b.staged = "", "", time.Time{}, nil
	b.access = baiduContainerReadOnly
	return old
}

func retireBaiduContainerStaged(staged *baiduContainerStaged) {
	if staged != nil && staged.retire != nil {
		staged.retire()
	}
}

func (b *baiduContainerBootstrap) retire(owner string) {
	b.mu.Lock()
	var old *baiduContainerStaged
	if owner != "" && owner == b.owner {
		old = b.clearLocked()
	}
	b.mu.Unlock()
	retireBaiduContainerStaged(old)
}
