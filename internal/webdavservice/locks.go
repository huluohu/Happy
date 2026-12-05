package webdavservice

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"path"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/webdav"
)

// The pinned x/net implementation uses predictable integer tokens, treats a
// list of lock conditions as OR, ignores Not/ETag, and does not recursively
// protect destructive collection operations. This adapter does not expose
// those semantics as successful RFC conditions. The service independently
// validates its narrow PUT token+ETag AND subset in the resource snapshot, then
// forwards exactly one positive token here. Other If forms remain rejected.
type lease struct {
	internal string
	details  webdav.LockDetails
	expires  time.Time
}
type leaseSystem struct {
	mu     sync.Mutex
	inner  webdav.LockSystem
	leases map[string]lease
}

func newLeaseSystem() *leaseSystem {
	return &leaseSystem{inner: webdav.NewMemLS(), leases: map[string]lease{}}
}

// snapshot is called only while the resource provider holds its exclusive
// domain transaction. It preserves absolute expiry, externally visible tokens
// and lock metadata, but creates independent library nodes. In particular, a
// failed Refresh/UNLOCK must not mutate the currently published lease table.
func (l *leaseSystem) snapshot(now time.Time) (*leaseSystem, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	next := newLeaseSystem()
	for token, current := range l.leases {
		if !now.Before(current.expires) {
			continue
		}
		details := current.details
		details.Duration = current.expires.Sub(now)
		internal, err := next.inner.Create(now, details)
		if err != nil {
			return nil, ErrUnavailable
		}
		current.internal = internal
		next.leases[token] = current
	}
	return next, nil
}

func (l *leaseSystem) collect(now time.Time) {
	for token, v := range l.leases {
		if !now.Before(v.expires) {
			l.inner.Unlock(now, v.internal)
			delete(l.leases, token)
		}
	}
}
func (l *leaseSystem) Create(now time.Time, d webdav.LockDetails) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.collect(now)
	if len(l.leases) >= 4096 {
		return "", ErrCapacity
	}
	if d.Duration < 0 || d.Duration > 5*time.Minute {
		d.Duration = 5 * time.Minute
	}
	d.Root = path.Clean("/" + d.Root)
	internal, e := l.inner.Create(now, d)
	if e != nil {
		return "", e
	}
	external := uuidLockToken()
	l.leases[external] = lease{internal, d, now.Add(d.Duration)}
	return external, nil
}
func (l *leaseSystem) Confirm(now time.Time, a, b string, conditions ...webdav.Condition) (func(), error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.collect(now)
	if len(conditions) != 1 || conditions[0].Not || conditions[0].ETag != "" {
		return nil, webdav.ErrConfirmationFailed
	}
	v, ok := l.leases[conditions[0].Token]
	if !ok {
		return nil, webdav.ErrConfirmationFailed
	}
	conditions[0].Token = v.internal
	return l.inner.Confirm(now, a, b, conditions...)
}
func (l *leaseSystem) Refresh(now time.Time, token string, d time.Duration) (webdav.LockDetails, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.collect(now)
	v, ok := l.leases[token]
	if !ok {
		return webdav.LockDetails{}, webdav.ErrNoSuchLock
	}
	if d < 0 || d > 5*time.Minute {
		d = 5 * time.Minute
	}
	detail, e := l.inner.Refresh(now, v.internal, d)
	if e == nil {
		v.details = detail
		v.expires = now.Add(d)
		l.leases[token] = v
	}
	return detail, e
}
func (l *leaseSystem) Unlock(now time.Time, token string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.collect(now)
	v, ok := l.leases[token]
	if !ok {
		return webdav.ErrNoSuchLock
	}
	e := l.inner.Unlock(now, v.internal)
	if e == nil || errors.Is(e, webdav.ErrNoSuchLock) {
		delete(l.leases, token)
	}
	return e
}
func (l *leaseSystem) descendants(paths []string, token string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.collect(time.Now())
	for _, p := range paths {
		p = path.Clean("/" + p)
		for t, v := range l.leases {
			if strings.HasPrefix(v.details.Root, p+"/") && t != token {
				return webdav.ErrLocked
			}
		}
	}
	return nil
}
func (l *leaseSystem) removePath(p string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.collect(now)
	p = path.Clean("/" + p)
	for token, v := range l.leases {
		if v.details.Root == p || strings.HasPrefix(v.details.Root, p+"/") {
			l.inner.Unlock(now, v.internal)
			delete(l.leases, token)
		}
	}
}
func singleLockToken(raw string) (string, bool) {
	if raw == "" {
		return "", true
	}
	s := strings.TrimSpace(raw)
	if len(s) < 5 || s[0] != '(' || s[len(s)-1] != ')' {
		return "", false
	}
	s = strings.TrimSpace(s[1 : len(s)-1])
	if len(s) < 3 || s[0] != '<' || s[len(s)-1] != '>' {
		return "", false
	}
	s = s[1 : len(s)-1]
	if strings.ContainsAny(s, "<> \t\r\n()[]") {
		return "", false
	}
	return s, true
}

func uuidLockToken() string {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic(e)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return "urn:uuid:" + h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
