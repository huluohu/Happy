package core

import (
	"context"
	"time"

	"happy.local/happy/internal/acmeissuer"
)

// The schedule can wait for a due time, but never supplies issuer custody,
// an order approval, or authority to retry a dispatched operation.
type nativeACMESchedule struct {
	due, expiry time.Time
}

const nativeACMEMaxScheduleWait = time.Minute

func waitNativeACMESchedule(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (s nativeACMESchedule) run(ctx context.Context, approvedUntil time.Time, now func() time.Time,
	wait func(context.Context, time.Duration) error, live func() bool, attempt func(context.Context) (bool, error)) (bool, error) {
	if ctx == nil || now == nil || wait == nil || live == nil || attempt == nil ||
		s.due.IsZero() || !s.due.Before(s.expiry) || !s.due.Before(approvedUntil) {
		return false, acmeissuer.ErrDenied
	}
	stopAt := s.expiry
	if approvedUntil.Before(stopAt) {
		stopAt = approvedUntil
	}
	for {
		if ctx.Err() != nil || !now().Before(stopAt) || !live() || ctx.Err() != nil {
			return false, acmeissuer.ErrDenied
		}
		observed := now()
		if !observed.Before(stopAt) {
			return false, acmeissuer.ErrDenied
		}
		if !observed.Before(s.due) {
			// Once invoked, preserve all failures, including uncertain CA
			// outcomes. Waiting and actual dispatch are never retried here.
			return attempt(ctx)
		}
		delay := min(s.due.Sub(observed), nativeACMEMaxScheduleWait)
		if wait(ctx, delay) != nil {
			return false, acmeissuer.ErrDenied
		}
	}
}
