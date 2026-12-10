package autoddnsmodel

import (
	"errors"
	"testing"
	"time"
)

func TestPlanWindowBoundsNoReplay(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 4, 0, 0, 1, time.UTC)
	d := 5 * time.Minute
	at := func(n int) time.Time { return t0.Add(time.Duration(n) * d) }
	ledger, err := NewAccounting(4, 1, t0)
	if err != nil {
		t.Fatal(err)
	}
	next, due, err := ledger.PlanWindow(t0, at(1), at(5), at(1).Add(-time.Nanosecond), 300)
	if err != nil || !due.IsZero() || !next.LastDue.Equal(t0) || next.Runs != 0 {
		t.Fatalf("early tick consumed a run: %+v %v %v", next, due, err)
	}
	tick := at(3).Add(time.Second)
	next, due, err = next.PlanWindow(t0, at(1), at(5), tick, 300)
	if err != nil || !due.Equal(at(3)) || !next.LastDue.Equal(at(3)) || next.Runs != 1 || next.RunSeq != 1 || next.Writes != 0 {
		t.Fatalf("expected exactly latest window, no catch-up: %+v %v %v", next, due, err)
	}
	repeated, due, err := next.PlanWindow(t0, at(1), at(5), tick, 300)
	if err != nil || !due.IsZero() || repeated.Runs != next.Runs {
		t.Fatalf("duplicate tick re-reserved: %+v %v %v", repeated, due, err)
	}
	_, due, err = next.PlanWindow(t0, at(1), at(5), tick.Add(-time.Nanosecond), 300)
	if !errors.Is(err, ErrClockRollback) || !due.IsZero() {
		t.Fatalf("rollback admitted a run: %v %v", due, err)
	}
	expired, due, err := next.PlanWindow(t0, at(1), at(5), at(5), 300)
	if err != nil || !due.IsZero() || !expired.LastDue.Equal(at(4)) || !expired.LastClock.Equal(at(5)) || expired.Runs != 1 || expired.Writes != 0 {
		t.Fatalf("expiry counted skipped slots or permitted a run: %+v %v %v", expired, due, err)
	}
}

func TestPlanWindowRearmAndBudget(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 4, 0, 0, 0, time.UTC)
	d := 5 * time.Minute
	at := func(n int) time.Time { return t0.Add(time.Duration(n) * d) }
	ledger, err := NewAccounting(1, 1, t0)
	if err != nil {
		t.Fatal(err)
	}
	idle, due, err := ledger.PlanWindow(t0, at(3), at(6), at(2), 300)
	if err != nil || !due.IsZero() || idle.Runs != 0 || !idle.LastDue.Equal(t0) {
		t.Fatalf("rearm caught earlier window: %+v %v %v", idle, due, err)
	}
	_, due, err = ledger.PlanWindow(t0, at(3).Add(time.Nanosecond), at(6), at(3), 300)
	if !errors.Is(err, ErrInvalid) || !due.IsZero() {
		t.Fatalf("off-grid starting bound accepted: %v %v", due, err)
	}
	next, due, err := idle.PlanWindow(t0, at(3), at(6), at(3), 300)
	if err != nil || !due.Equal(at(3)) || next.Runs != 1 {
		t.Fatalf("reviewed starting slot not admitted: %+v %v %v", next, due, err)
	}
	next, due, err = next.PlanWindow(t0, at(3), at(6), at(4), 300)
	if err != nil || !due.IsZero() || next.Runs != 1 || !next.LastDue.Equal(at(4)) {
		t.Fatalf("exhausted budget authorized a run or failed to skip: %+v %v %v", next, due, err)
	}
}

func TestPlanWindowUTCUpperBoundary(t *testing.T) {
	t0 := time.Date(9999, 12, 31, 23, 54, 59, 999999998, time.UTC)
	due := t0.Add(5 * time.Minute)
	until := due.Add(time.Nanosecond)
	ledger, err := NewAccounting(1, 1, t0)
	if err != nil {
		t.Fatal(err)
	}
	_, observed, err := ledger.PlanWindow(t0, due, until, due, 300)
	if err != nil || !observed.Equal(due) {
		t.Fatalf("last nanosecond window lost: %v %v", observed, err)
	}
	next, observed, err := ledger.PlanWindow(t0, due, until, until, 300)
	if err != nil || !observed.IsZero() || !next.LastDue.Equal(due) || next.Runs != 0 {
		t.Fatalf("strict expiry or upper calendar arithmetic failed: %+v %v %v", next, observed, err)
	}
}

func TestPlanWindowObservesClockBeforeFirstEligible(t *testing.T) {
	anchor := time.Date(2026, 12, 10, 4, 0, 0, 0, time.UTC)
	first, until := anchor.Add(10*time.Minute), anchor.Add(30*time.Minute)
	before := first.Add(-time.Nanosecond)
	ledger, err := NewAccounting(4, 1, anchor)
	if err != nil {
		t.Fatal(err)
	}
	next, due, err := ledger.PlanWindow(anchor, first, until, before, 300)
	if err != nil || !due.IsZero() || !next.LastClock.Equal(before) || !next.LastDue.Equal(anchor) || next.Runs != 0 {
		t.Fatalf("early valid observation must advance only clock: %+v %v %v", next, due, err)
	}
	got, due, err := next.PlanWindow(anchor, first, until, before.Add(-time.Nanosecond), 300)
	if !errors.Is(err, ErrClockRollback) || !due.IsZero() || !got.LastClock.Equal(before) {
		t.Fatalf("rollback after a no-run tick was not refused: %+v %v %v", got, due, err)
	}
}
