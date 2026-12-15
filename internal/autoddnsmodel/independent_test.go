package autoddnsmodel

import (
	"strings"
	"testing"
	"time"
)

func TestIndependentPreparedWatermarkRequiresDistinctWrite(t *testing.T) {
	clock := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)
	a := Accounting{RunSeq: 2, Runs: 2, Writes: 1, RunBudget: 3, WriteBudget: 3, LastPreparedSeq: 2, LastDue: clock, LastClock: clock, Fences: []Fence{{Target: strings.Repeat("a", 64), RunID: strings.Repeat("b", 48), Actor: "owner", IntentDigest: strings.Repeat("c", 64), RunSeq: 1, State: "unknown"}}}
	// The retained run1 consumed a write; the distinct last-prepared run2 did too.
	// One recorded write cannot represent both, even if run2 was already verified.
	if _, err := a.Recover(); err == nil {
		t.Fatal("accepted two distinct prepared runs with only one consumed write")
	}
	a.Writes = 2
	if _, err := a.Recover(); err != nil {
		t.Fatalf("legal two-write history rejected: %v", err)
	}
}
