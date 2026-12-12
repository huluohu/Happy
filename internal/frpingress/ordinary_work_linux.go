//go:build linux

package frpingress

import "net"

// The stock STCP shim calls this only with an ordinary lease already minted
// for authenticated registration and listener scope. It does not authenticate
// a connector, pick a route, or mint a lease.
func (l *ordinaryLease) workCurrent() bool {
	if l == nil {
		return false
	}
	m := l.manager
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.liveCurrent(l.context, m.scope) && !m.streams.fenced(l.member.key)
}

// Adopt only the offered work connection before invoking the stock helper's
// one-shot start callback. Never hold manager or stream locks during I/O.
// The handler still owns finish, and must call it after the stock shim has
// waited for an entered callback to settle.
func (l *ordinaryLease) startWork(work net.Conn, start func() error) error {
	if start == nil || !l.workCurrent() || !l.attach(l.context, work) {
		return ErrRetirementStale
	}
	if err := start(); err != nil {
		return err
	}
	if !l.workCurrent() || !l.manager.streams.advanceWorkPhase(l.context, l.member, 1) {
		return ErrRetirementStale
	}
	return nil
}

// Called only by the typed stock adapter after its exact once-guard accepted
// the candidate on this already-owned endpoint.
func (l *ordinaryLease) confirmStarted() bool {
	if !l.workCurrent() || !l.manager.streams.advanceWorkPhase(l.context, l.member, 2) {
		return false
	}
	g := l.manager.streams
	g.mu.Lock()
	defer g.mu.Unlock()
	if l.member.released || g.states[l.member.key].withdrawn || l.context.Err() != nil {
		return false
	}
	l.member.witness = l
	return true
}
