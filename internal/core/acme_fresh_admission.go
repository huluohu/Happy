package core

import (
	"context"
	"errors"
	"sync"
	"time"
)

var errFreshAdmission = errors.New("acme_fresh_admission_denied")

// freshAdmission is component-local, not a Gateway owner/source mint. Acquire
// and retire share one linearization lock; join must run outside external locks.
type freshAdmission struct {
	mu         sync.Mutex
	wg         sync.WaitGroup
	generation string
	expires    time.Time
	retired    bool
	leases     map[*freshEffectLease]struct{}
	timer      *time.Timer
}
type freshEffectLease struct {
	ctx    context.Context
	cancel context.CancelFunc
	gate   *freshAdmission
	once   sync.Once
}

func newFreshAdmission(generation string, expires time.Time) (*freshAdmission, error) {
	if generation == "" || len(generation) > 128 || !time.Now().Before(expires) || expires.After(time.Now().Add(5*time.Minute)) {
		return nil, errFreshAdmission
	}
	g := &freshAdmission{generation: generation, expires: expires, leases: map[*freshEffectLease]struct{}{}}
	g.mu.Lock()
	g.timer = time.AfterFunc(time.Until(expires), g.retire)
	g.mu.Unlock()
	return g, nil
}
func (g *freshAdmission) acquire(ctx context.Context, generation string) (*freshEffectLease, error) {
	if g == nil || ctx == nil {
		return nil, errFreshAdmission
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.retired || generation != g.generation || ctx.Err() != nil || !time.Now().Before(g.expires) {
		return nil, errFreshAdmission
	}
	linked, cancel := context.WithCancel(ctx)
	l := &freshEffectLease{ctx: linked, cancel: cancel, gate: g}
	g.wg.Add(1)
	g.leases[l] = struct{}{}
	return l, nil
}
func (l *freshEffectLease) release() {
	if l == nil {
		return
	}
	l.once.Do(func() { l.gate.mu.Lock(); delete(l.gate.leases, l); l.gate.mu.Unlock(); l.cancel(); l.gate.wg.Done() })
}
func (g *freshAdmission) retire() {
	if g == nil {
		return
	}
	g.mu.Lock()
	if g.retired {
		g.mu.Unlock()
		return
	}
	g.retired = true
	if g.timer != nil {
		g.timer.Stop()
	}
	leases := make([]*freshEffectLease, 0, len(g.leases))
	for l := range g.leases {
		leases = append(leases, l)
	}
	g.mu.Unlock()
	// Never join while holding the gate: admitted effects release through it.
	for _, l := range leases {
		l.cancel()
	}
}
func (g *freshAdmission) join() {
	if g != nil {
		g.retire()
		g.wg.Wait()
	}
}
