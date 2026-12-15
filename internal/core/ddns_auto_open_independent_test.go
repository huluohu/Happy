package core

import (
	"happy.local/happy/internal/autoddnsmodel"
	"testing"
)

func TestIndependentAutoRecoveryPersistedClockRollback(t *testing.T) {
	g, path := autoFormalGateway(t)
	a, p, _, prepared := autoPopulated(t, g, true)
	p.Counters.LastObservedClock = "2026-11-18T01:00:00.000000000Z"
	a.Policies[0] = autoFixtureMeta(t, "policy", p, 8192)
	a.Header = autoFixtureMeta(t, "header", autoDNSHeader{1, 0, p.Counters.LastObservedClock}, 4096)
	s := g.state
	s.Schema = 36
	s.AutoDNS = a
	if e := validateAutoDNSState(s); e != nil {
		t.Fatal("valid highwater source", e)
	}
	now, _ := autoddnsmodel.ParseUTC("2026-11-18T00:30:00.000000000Z")
	w := &autoCountWriter{base: fileStateWriter{path}}
	out, e := recoverAutoDNSForOpen(s, now, w)
	if e != nil {
		t.Fatal(e)
	}
	v, e := decodeAutoDomain(out.AutoDNS)
	if e != nil {
		t.Fatal(e)
	}
	r := v.unknown[prepared.ID]
	if r.Code != "clock_rollback" {
		t.Errorf("persisted highwater rollback mislabeled %q", r.Code)
	}
	if r.Status != "unknown" || v.header.LastObservedClock != p.Counters.LastObservedClock || *r.FinishedAt != "2026-11-18T00:30:00.000000000Z" || w.calls != 1 {
		t.Fatal("recovery lost truthful time, highwater or one-save boundary")
	}
}
