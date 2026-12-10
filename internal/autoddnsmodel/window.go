package autoddnsmodel

import (
	"errors"
	"time"
)

var ErrClockRollback = errors.New("auto_clock_rollback")

// PlanWindow models a tick against one stable policy slot. firstEligible is
// the first grid point authorized at approval or rearm. A nonzero returned due
// describes exactly one run already charged to the returned accounting. Zero
// due can still advance LastDue, skipping elapsed slots without using budget.
// Every accepted sample advances LastClock even when no window was due.
//
// This does not grant permission or schedule I/O. A controller must serialize
// against the current durable ledger, check authority and active run state,
// commit the returned accounting before any discovery, and recheck the chosen
// window after the save acknowledgement.
func (a Accounting) PlanWindow(anchor, firstEligible, until, now time.Time, interval uint64) (Accounting, time.Time, error) {
	zero := time.Time{}
	if !a.valid() || !grantSpan(anchor, until, interval) || !validTime(now) || !validTime(firstEligible) || !firstEligible.After(anchor) || !firstEligible.Before(until) {
		return a, zero, ErrInvalid
	}
	step := time.Duration(interval) * time.Second
	if firstEligible.Sub(anchor)%step != 0 {
		return a, zero, ErrInvalid
	}
	if now.Before(a.LastClock) {
		return a, zero, ErrClockRollback
	}
	if now.Before(anchor) {
		return a, zero, ErrInvalid
	}
	if now.Before(firstEligible) {
		a.LastClock = now
		return a, zero, nil
	}
	limit := now
	expired := !now.Before(until)
	if expired {
		// Clamp before subtracting from anchor, so even a distant wall-clock
		// jump stays inside the validated grant duration.
		limit = until.Add(-time.Nanosecond)
	}
	latest := anchor.Add(limit.Sub(anchor).Truncate(step))
	if !latest.After(a.LastDue) {
		a.LastClock = now
		return a, zero, nil
	}
	if expired || a.Runs >= a.RunBudget || a.RunSeq >= MaxCounter {
		next := cloneAccounting(a)
		next.LastDue, next.LastClock = latest, now
		return next, zero, nil
	}
	next, err := a.ReserveDue(latest, now)
	if err != nil {
		return a, zero, err
	}
	return next, latest, nil
}
