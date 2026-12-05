package core

import (
	"happy.local/happy/internal/autoddnsmodel"
	"testing"
)

func TestAutoDNSStorageNoNewTerminalOrLateAdmission(t *testing.T) {
	prepared := independentAutoRun(t)
	empty := func(version uint64) autoDomainView {
		return autoDomainView{header: autoDNSHeader{version, 0, autoFixtureClock}, known: map[string]autoddnsmodel.RunEvidence{}, unknown: map[string]autoddnsmodel.RunEvidence{}, active: map[string]autoddnsmodel.RunEvidence{}}
	}
	for _, status := range []string{"succeeded", "unknown"} {
		t.Run(status, func(t *testing.T) {
			old, next := empty(1), empty(2)
			r := prepared
			r.Phase = "terminal"
			r.Status = status
			if status == "unknown" {
				next.unknown[r.ID] = r
			} else {
				next.known[r.ID] = r
			}
			if e := validateAutoTransition(old, next); e == nil {
				t.Fatal("inserted terminal with no durable active predecessor")
			}
		})
	}
	for _, phase := range []string{"observing", "patch_prepared", "reserved"} {
		t.Run(phase, func(t *testing.T) {
			old, next := empty(1), empty(2)
			r := prepared
			r.Phase = phase
			next.active[r.ID] = r
			e := validateAutoTransition(old, next)
			if (e == nil) != (phase == "reserved") {
				t.Fatalf("new admission phase %s err=%v", phase, e)
			}
		})
	}
	// This tests only transition admission. Full-domain shape/pair checks run before it.
}
