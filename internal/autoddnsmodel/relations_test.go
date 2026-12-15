package autoddnsmodel

import (
	"testing"
	"time"
)

func TestAccountingRejectsImpossibleConsumedCounters(t *testing.T) {
	t0 := tm("2026-11-18T00:00:00.000000000Z")
	a, e := NewAccounting(5, 5, t0)
	if e != nil {
		t.Fatal(e)
	}
	// First model slice has no renewal: Runs must exactly equal RunSeq.
	a.Runs = 1
	if _, e = a.ReserveDue(t0.Add(300*time.Second), t0.Add(300*time.Second)); e == nil {
		t.Fatal("unconsumed sequence already has spent run budget")
	}
	a.Runs = 0
	a.LastPreparedSeq = 1
	a.RunSeq = 1
	if _, e = a.Recover(); e == nil {
		t.Fatal("prepared sequence without spent write/run evidence accepted")
	}
}
