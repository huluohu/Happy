package filebrowsertest

import (
	"context"
	"errors"
	"sync"
	"time"

	"happy.local/happy/internal/filebrowser"
)

type Claims struct {
	OwnerID, Epoch, SessionBinding string
	IdentityVersion                uint64
	ExpiresAt                      time.Time
}

// Access separates immutable captured claims from live revocation/version state.
// Its injected clock is queried by Check/admission, never by a wall-clock timer.
// Callbacks are synchronous, memory-only and run exactly once per admission.
type Access struct {
	claims      Claims
	now         func() time.Time
	context     context.Context
	cancel      context.CancelFunc
	mu          sync.Mutex
	liveVersion uint64
	terminal    error
	admitted    int
	pauseMu     sync.Mutex
	pause       *Barrier
}

var _ filebrowser.Access = (*Access)(nil)

func NewAccess(claims Claims, now func() time.Time) *Access {
	if now == nil {
		now = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	a := &Access{claims: claims, now: now, context: ctx, cancel: cancel, liveVersion: claims.IdentityVersion}
	a.mu.Lock()
	a.checkLocked()
	a.mu.Unlock()
	return a
}
func (a *Access) OwnerID() string          { return a.claims.OwnerID }
func (a *Access) IdentityEpoch() string    { return a.claims.Epoch }
func (a *Access) IdentityVersion() uint64  { return a.claims.IdentityVersion }
func (a *Access) SessionBinding() string   { return a.claims.SessionBinding }
func (a *Access) Context() context.Context { return a.context }
func (a *Access) invalidateLocked(err error) {
	if a.terminal == nil {
		a.terminal = err
		a.cancel()
	}
}
func (a *Access) checkLocked() error {
	if a.terminal != nil {
		return a.terminal
	}
	if a.claims.OwnerID == "" || a.claims.Epoch == "" || a.claims.SessionBinding == "" || a.claims.IdentityVersion > filebrowser.MaxSafeInteger || a.liveVersion != a.claims.IdentityVersion {
		a.invalidateLocked(context.Canceled)
	} else if !a.now().Before(a.claims.ExpiresAt) {
		a.invalidateLocked(context.DeadlineExceeded)
	}
	return a.terminal
}
func (a *Access) Check() error { a.mu.Lock(); defer a.mu.Unlock(); return a.checkLocked() }
func (a *Access) AdmitMutation(callback func() error) error {
	a.pauseMu.Lock()
	b := a.pause
	a.pause = nil
	a.pauseMu.Unlock()
	if b != nil {
		b.wait()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.checkLocked(); err != nil {
		return err
	}
	if callback == nil {
		return errors.New("nil admission callback")
	}
	a.admitted++
	return callback()
}
func (a *Access) Revoke() { a.mu.Lock(); defer a.mu.Unlock(); a.invalidateLocked(context.Canceled) }
func (a *Access) ChangeIdentityVersion(version uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.liveVersion = version
	if version != a.claims.IdentityVersion {
		a.invalidateLocked(context.Canceled)
	}
}
func (a *Access) PauseAdmission() *Barrier {
	a.pauseMu.Lock()
	defer a.pauseMu.Unlock()
	a.pause = newBarrier()
	return a.pause
}
func (a *Access) Admitted() int { a.mu.Lock(); defer a.mu.Unlock(); return a.admitted }
func (a *Access) Close()        { a.Revoke() }
