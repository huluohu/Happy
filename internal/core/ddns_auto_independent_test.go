package core

import (
	"happy.local/happy/internal/autoddnsmodel"
	"strings"
	"testing"
)

func independentAutoRun(t *testing.T) autoddnsmodel.RunEvidence {
	t.Helper()
	s := func(v string) *string { return &v }
	r := autoddnsmodel.RunEvidence{ID: strings.Repeat("1", 48), PolicyID: strings.Repeat("2", 48), InstanceID: strings.Repeat("3", 48), Revision: 1, RunSeq: 1, Actor: "owner", Service: "ddns", ConfigVersion: 1, DueAt: autoFixtureClock, StartedAt: "2026-11-18T00:00:00.000000001Z", PatchPreparedAt: s("2026-11-18T00:00:00.000000003Z"), Phase: "patch_prepared", Status: "running", Code: "auto_patch_prepared", Target: autoddnsmodel.TargetEvidence{Provider: "cloudflare-v1", CredentialRef: "home", ZoneID: strings.Repeat("a", 32), RecordID: strings.Repeat("b", 32), RecordName: "home.example.com", RecordType: "A", ConfigDigest: strings.Repeat("c", 64)}, Observation: &autoddnsmodel.ObservationEvidence{Source: "ipify-ipv4-v1", Family: "ipv4", Address: "8.8.8.8", ObservedAt: "2026-11-18T00:00:00.000000002Z"}, Before: s("1.1.1.1"), After: s("8.8.8.8")}
	d, e := autoddnsmodel.IntentDigestFor(r)
	if e != nil {
		t.Fatal(e)
	}
	r.IntentDigest = &d
	return r
}
func TestIndependentAutoStorePhaseAndClockBoundaries(t *testing.T) {
	prepared := independentAutoRun(t)
	t.Run("prepared-required", func(t *testing.T) {
		old := prepared
		old.Phase = "observing"
		old.Code = "auto_observing"
		old.After = nil
		old.IntentDigest = nil
		old.PatchPreparedAt = nil
		terminal := prepared
		terminal.Phase = "terminal"
		terminal.Status = "succeeded"
		terminal.Code = "auto_verified"
		end := "2026-11-18T00:00:00.000000004Z"
		terminal.FinishedAt = &end
		if autoddnsmodel.ValidateEvidence(autoddnsmodel.Evidence{Run: old}) != nil || autoddnsmodel.ValidateEvidence(autoddnsmodel.Evidence{Run: terminal}) != nil {
			t.Fatal("invalid standalone fixtures")
		}
		if autoStableRun(old, terminal) {
			t.Error("accepted known PATCH terminal without prior durable prepared")
		}
		if !autoStableRun(prepared, terminal) {
			t.Error("legal prepared to verified rejected")
		}
	})
	t.Run("clock-highwater", func(t *testing.T) {
		a := autoFixtureDomain(t)
		clock := prepared.StartedAt
		p := autoDNSPolicy{ID: prepared.PolicyID, InstanceID: prepared.InstanceID, Revision: 1, Name: "test", Actor: prepared.Actor, Service: prepared.Service, Target: prepared.Target, Source: "ipify-ipv4-v1", IntervalSeconds: 300, AnchorUTC: autoFixtureClock, Until: "2026-11-19T00:00:00.000000000Z", Condition: "needs_rearm", Code: "auto_needs_rearm", Grant: []byte("null"), StopEvidence: []byte("null"), Counters: autoDNSCounters{LastRunSeq: 1, LastPreparedSeq: 1, RunsTotal: 1, WritesTotal: 1, LastConsumedDueUTC: autoFixtureClock, LastObservedClock: clock, RunBudget: 2, WriteBudget: 2}}
		a.Header = autoFixtureMeta(t, "header", autoDNSHeader{1, 0, clock}, 4096)
		a.Policies[0] = autoFixtureMeta(t, "policy", p, 8192)
		var e error
		a.Runs[256], e = autoddnsmodel.EncodeRunSlot(&prepared)
		if e != nil {
			t.Fatal(e)
		}
		a.Fences[0], e = autoddnsmodel.EncodeFenceSlot(&autoddnsmodel.FullFence{State: "reserved", Run: prepared})
		if e != nil {
			t.Fatal(e)
		}
		if _, e = decodeAutoDomain(a); e == nil {
			t.Error("prepared and observation exceed persisted policy/header highwater")
		}
		clock = *prepared.PatchPreparedAt
		p.Counters.LastObservedClock = clock
		a.Header = autoFixtureMeta(t, "header", autoDNSHeader{1, 0, clock}, 4096)
		a.Policies[0] = autoFixtureMeta(t, "policy", p, 8192)
		if _, e = decodeAutoDomain(a); e != nil {
			t.Fatal("equal highwater legal positive rejected", e)
		}
	})
}
