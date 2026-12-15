package autoddnsmodel

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestEvidenceAllTerminalCodeSetsAndRecoveryClock(t *testing.T) {
	end := "2026-11-18T00:00:00.000000004Z"
	for _, code := range []string{"cancelled", "interrupted", "clock_rollback"} {
		r := observedRun()
		r.Phase = "terminal"
		r.Status = "cancelled"
		r.Code = code
		r.FinishedAt = &end
		roundtrip(t, Evidence{Run: r})
	}
	r := preparedRun(t)
	r.Phase = "terminal"
	r.Status = "cancelled"
	r.Code = "pre_send_cancelled"
	r.FinishedAt = &end
	roundtrip(t, Evidence{Run: r})
	// This is persisted shape, NOT an authority to produce that cancellation.
	for _, code := range []string{"auto_provider_unknown", "persistence_uncertain", "interrupted", "clock_rollback", "authority_revoked"} {
		r := preparedRun(t)
		r.Phase = "terminal"
		r.Status = "unknown"
		r.Code = code
		r.FinishedAt = &end
		roundtrip(t, Evidence{r, &FullFence{"unknown", r}})
	}
	for _, phase := range []string{"reserved", "observing", "patch_prepared", "terminal"} {
		r := preparedRun(t)
		r.Phase = phase
		r.Code = "secret raw upstream message"
		if ValidateEvidence(Evidence{Run: r}) == nil {
			t.Fatal("open code accepted")
		}
	}
	r = preparedRun(t)
	got, e := RecoverEvidence(Evidence{r, &FullFence{"reserved", r}}, "0001-01-01T00:00:00.000000000Z")
	if e != nil || *got.Run.FinishedAt != *r.PatchPreparedAt {
		t.Fatal("rollback recovery did not clamp to evidence watermark", e)
	}
	// Full year range without UnixNano overflow.
	r = baseRun()
	r.DueAt = "9999-12-31T23:59:59.999999998Z"
	r.StartedAt = "9999-12-31T23:59:59.999999999Z"
	roundtrip(t, Evidence{Run: r})
	r.DueAt = "0001-01-01T00:00:00.000000000Z"
	r.StartedAt = "0001-01-01T00:00:00.000000001Z"
	roundtrip(t, Evidence{Run: r})
}
func TestEvidenceStrictNestedShapesAndFamilies(t *testing.T) {
	r := preparedRun(t)
	e := Evidence{r, &FullFence{"reserved", r}}
	b, err := EncodeEvidence(e)
	if err != nil {
		t.Fatal(err)
	}
	bads := [][]byte{bytes.Replace(b, []byte(`"zoneId":`), []byte(`"ZONEID":`), 1), bytes.Replace(b, []byte(`"provider":"cloudflare-v1"`), []byte(`"provider":null`), 1), bytes.Replace(b, []byte(`"recordType":"A"`), []byte(`"recordType":"A","record\u0054ype":"AAAA"`), 1), bytes.Replace(b, []byte(`"revision":1`), []byte(`"revision":1.0`), 1), bytes.Replace(b, []byte(`"status":"running"`), []byte(`"status":"running","unexpected":0`), 1), append(append([]byte{}, b...), 0xff), []byte(strings.Repeat(" ", maxEvidenceBytes) + string(b))}
	for i, bad := range bads {
		if _, e := DecodeEvidence(bad); e == nil {
			t.Fatalf("nested invalid shape %d accepted", i)
		}
	}
	// AAAA full observation and before value reuse the exact canonical validators.
	r = observedRun()
	r.Target.RecordType = "AAAA"
	r.Observation = &ObservationEvidence{"ipify-ipv6-v1", "ipv6", "2606:4700:4700::1111", r.Observation.ObservedAt}
	r.Before = sp("::")
	roundtrip(t, Evidence{Run: r})
	r.Observation.Address = "3000::1"
	if ValidateEvidence(Evidence{Run: r}) == nil {
		t.Fatal("reserved discovery address accepted")
	}
	// Missing nullable key is still missing, not implicitly null.
	b, _ = json.Marshal(Evidence{Run: baseRun()})
	b = bytes.Replace(b, []byte(`,"intentDigest":null`), nil, 1)
	if _, e := DecodeEvidence(b); e == nil {
		t.Fatal("missing nullable field accepted")
	}
}
