package autoddnsmodel

import "testing"

func TestRecoveryClockRollbackIsNotOrdinaryInterruption(t *testing.T) {
	r := preparedRun(t)
	got, e := RecoverEvidence(Evidence{r, &FullFence{"reserved", r}}, "2026-11-18T00:00:00.000000002Z")
	if e != nil || got.Run.Code != "clock_rollback" || got.Run.Status != "unknown" {
		t.Fatalf("rollback must retain unknown with distinct safe code, got %s/%s %v", got.Run.Status, got.Run.Code, e)
	}
	r = observedRun()
	got, e = RecoverEvidence(Evidence{Run: r}, "2026-11-18T00:00:00.000000001Z")
	if e != nil || got.Run.Code != "clock_rollback" || got.Run.Status != "cancelled" {
		t.Fatal("GET-only rollback must remain non-PATCH cancellation", e)
	}
}
