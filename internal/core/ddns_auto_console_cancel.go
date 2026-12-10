package core

import "happy.local/happy/internal/autoddnsmodel"

// CancelDDNSCheck can discard only the exact live issued owner's queued
// read-only timer. reserveAutoDDNSDue and this method share g.mu; clearing
// that exact lease is the cancellation boundary, not Timer.Stop's result.
// Nothing can claim cancellation after the scheduler consumes the lease.
func (g *Gateway) CancelDDNSCheck(p Principal, service, scheduleID, dueUTC string) (DDNSCheckStatus, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.autoDNSPasswordOwnerLocked(p); e != nil {
		return DDNSCheckStatus{}, e
	}
	if !autoHex(scheduleID, 48) {
		return DDNSCheckStatus{}, fail("auto_check_unavailable")
	}
	due, e := autoddnsmodel.ParseUTC(dueUTC)
	if e != nil {
		return DDNSCheckStatus{}, fail("auto_check_unavailable")
	}
	target, ok := g.ddnsConsoleTargetLocked(service)
	if !ok {
		return DDNSCheckStatus{}, fail("auto_check_unavailable")
	}
	exact := func(work *ddnsCheckConsoleTimer) bool {
		return work != nil && work.authority == p.authority && work.checkName == service && work.review.public.ID == scheduleID && work.due.Equal(due) &&
			work.review.target == target && g.state.Version == work.review.version && g.state.AppliedVersion == work.review.applied
	}
	out := DDNSCheckStatus{Service: service, State: "cancelled_before_read", DueUTC: dueUTC}
	if exact(g.autoDNSConsoleCancelled) {
		return out, nil
	}
	next := g.autoDNSConsoleTimer
	if next == nil {
		return DDNSCheckStatus{}, fail("auto_check_too_late")
	}
	if !exact(next) {
		return DDNSCheckStatus{}, fail("auto_check_unavailable")
	}
	lease := g.autoDNSRearmLeases[next.policySlot]
	if lease == nil || lease.review.id != next.policyID || lease.review.authority != p.authority || !lease.review.preview.firstFuture.Equal(due) {
		return DDNSCheckStatus{}, fail("auto_check_too_late")
	}
	if !g.now().UTC().Before(next.due.Add(autoDDNSFirstWindow)) {
		return DDNSCheckStatus{}, fail("auto_check_expired")
	}
	g.autoDNSRearmLeases[next.policySlot] = nil
	g.autoDNSConsoleTimer = nil
	g.autoDNSConsoleCancelled = next
	next.timer.Stop() // Wake might already be waiting on g.mu; lease is gone regardless.
	return out, nil
}
