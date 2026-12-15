package core

import (
	"happy.local/happy/internal/autoddnsmodel"
	"strings"
	"testing"
	"time"
)

func TestIndependentAutoStoreTargetFences(t *testing.T) {
	g, _ := autoFormalGateway(t)
	a, p, _, unknown := autoPopulated(t, g, false)
	if _, e := decodeAutoDomain(a); e != nil {
		t.Fatal("base unknown", e)
	}
	t.Run("get-active-cannot-bypass-unknown", func(t *testing.T) {
		b := autoCopySlots(a)
		q := p
		r := unknown
		r.ID = strings.Repeat("e", 48)
		r.RunSeq = 3
		r.Phase = "reserved"
		r.Status = "running"
		r.Code = "auto_reserved"
		r.FinishedAt = nil
		r.PatchPreparedAt = nil
		r.Observation = nil
		r.Before = nil
		r.After = nil
		r.IntentDigest = nil
		due, _ := autoddnsmodel.ParseUTC(r.DueAt)
		r.DueAt = due.Add(300 * time.Second).Format("2006-01-02T15:04:05.000000000Z")
		r.StartedAt = due.Add(300*time.Second + time.Nanosecond).Format("2006-01-02T15:04:05.000000000Z")
		q.Counters.LastRunSeq = 3
		q.Counters.RunsTotal = 3
		q.Counters.LastConsumedDueUTC = r.DueAt
		q.Counters.LastObservedClock = r.StartedAt
		b.Header = autoFixtureMeta(t, "header", autoDNSHeader{1, 0, r.StartedAt}, 4096)
		b.Policies[0] = autoFixtureMeta(t, "policy", q, 8192)
		var e error
		b.Runs[256], e = autoddnsmodel.EncodeRunSlot(&r)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = decodeAutoDomain(b); e == nil {
			t.Error("GET-only active bypassed permanent target unknown")
		}
		// A distinct target in a past instance is structurally legal retained history.
		r.InstanceID = strings.Repeat("9", 48)
		r.Target.RecordID = strings.Repeat("8", 32)
		b.Runs[256], e = autoddnsmodel.EncodeRunSlot(&r)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = decodeAutoDomain(b); e != nil {
			t.Fatal("distinct target positive rejected", e)
		}
	})
	t.Run("manual-unresolved-target", func(t *testing.T) {
		manual := cloudflareEvidenceFixture()
		if e := validateCloudflareDNSEvidenceState(manual); e != nil {
			t.Fatal("manual positive invalid", e)
		}
		s := g.state
		s.Schema = 36
		s.AutoDNS = a
		s.Jobs = manual.Jobs
		s.Audit = manual.Audit
		s.Keys = manual.Keys
		if e := validateAutoDNSState(s); e == nil {
			t.Error("manual unresolved and auto unknown share target")
		}
		s.Jobs = nil
		s.Audit = nil
		s.Keys = map[string]string{}
		if e := validateAutoDNSState(s); e != nil {
			t.Fatal("no manual conflict positive rejected", e)
		}
	})
}
