package autoddnsmodel

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func sp(s string) *string { return &s }
func baseRun() RunEvidence {
	return RunEvidence{ID: strings.Repeat("1", 48), PolicyID: strings.Repeat("2", 48), InstanceID: strings.Repeat("3", 48), Revision: 1, RunSeq: 1, Actor: "owner", Service: "动态域名", ConfigVersion: 1, DueAt: "2026-11-18T00:00:00.000000000Z", StartedAt: "2026-11-18T00:00:00.000000001Z", Phase: "reserved", Status: "running", Code: "auto_reserved", Target: TargetEvidence{"cloudflare-v1", "home", strings.Repeat("a", 32), strings.Repeat("b", 32), "home.example.com", "A", strings.Repeat("c", 64)}}
}
func observedRun() RunEvidence {
	r := baseRun()
	r.Phase = "observing"
	r.Code = "auto_observing"
	r.Observation = &ObservationEvidence{"ipify-ipv4-v1", "ipv4", "8.8.8.8", "2026-11-18T00:00:00.000000002Z"}
	r.Before = sp("1.1.1.1")
	return r
}
func preparedRun(t *testing.T) RunEvidence {
	t.Helper()
	r := observedRun()
	r.Phase = "patch_prepared"
	r.Code = "auto_patch_prepared"
	r.After = sp(r.Observation.Address)
	r.PatchPreparedAt = sp("2026-11-18T00:00:00.000000003Z")
	d, e := IntentDigestFor(r)
	if e != nil {
		t.Fatal("valid intent rejected", e)
	}
	r.IntentDigest = &d
	return r
}
func roundtrip(t *testing.T, e Evidence) {
	t.Helper()
	b, err := EncodeEvidence(e)
	if err != nil {
		t.Fatal("valid evidence rejected", err)
	}
	got, err := DecodeEvidence(b)
	if err != nil || !reflect.DeepEqual(got, e) {
		t.Fatal("evidence roundtrip lost immutable data", err)
	}
}
func TestEvidenceValidPhasesRoundTrip(t *testing.T) {
	roundtrip(t, Evidence{Run: baseRun()})
	roundtrip(t, Evidence{Run: observedRun()})
	r := preparedRun(t)
	roundtrip(t, Evidence{r, &FullFence{"reserved", r}})
	r.Phase = "terminal"
	r.Status = "succeeded"
	r.Code = "auto_verified"
	r.FinishedAt = sp("2026-11-18T00:00:00.000000004Z")
	roundtrip(t, Evidence{Run: r})
	r.Status = "unknown"
	r.Code = "auto_provider_unknown"
	roundtrip(t, Evidence{r, &FullFence{"unknown", r}})
	r = observedRun()
	r.Phase = "terminal"
	r.Status = "no_op"
	r.Code = "auto_noop"
	r.Before = sp(r.Observation.Address)
	r.After = sp(r.Observation.Address)
	r.FinishedAt = sp("2026-11-18T00:00:00.000000003Z")
	roundtrip(t, Evidence{Run: r})
	for _, code := range []string{"discovery_unavailable", "provider_read_unavailable", "auto_capacity"} {
		r = baseRun()
		r.Phase = "terminal"
		r.Status = "failed"
		r.Code = code
		r.FinishedAt = sp("2026-11-18T00:00:00.000000003Z")
		roundtrip(t, Evidence{Run: r})
	}
}
func TestEvidenceUnknownFenceAndDigestBinding(t *testing.T) {
	r := preparedRun(t)
	r.Phase = "terminal"
	r.Status = "unknown"
	r.Code = "auto_provider_unknown"
	r.FinishedAt = sp("2026-11-18T00:00:00.000000004Z")
	e := Evidence{r, &FullFence{"unknown", r}}
	if ValidateEvidence(e) != nil {
		t.Fatal("valid unknown refused")
	}
	bad := e
	bad.Fence = nil
	if ValidateEvidence(bad) == nil {
		t.Fatal("unknown lacks permanent full evidence")
	}
	bad = e
	f := *e.Fence
	f.Run.Actor = "other"
	bad.Fence = &f
	if ValidateEvidence(bad) == nil {
		t.Fatal("fence original actor mismatch accepted")
	}
	for _, mut := range []func(*RunEvidence){func(r *RunEvidence) { r.Service = "different" }, func(r *RunEvidence) { r.RunSeq++ }, func(r *RunEvidence) { r.Target.RecordID = strings.Repeat("e", 32) }, func(r *RunEvidence) { r.Before = sp("9.9.9.9") }} {
		r2 := r
		mut(&r2)
		if ValidateEvidence(Evidence{r2, &FullFence{"unknown", r2}}) == nil {
			t.Fatal("bound intent mutated without digest update")
		}
	}
}
func TestEvidenceClosedJSONAndPhaseContradictions(t *testing.T) {
	good := Evidence{Run: baseRun()}
	b, _ := json.Marshal(good)
	if _, e := DecodeEvidence(b); e != nil {
		t.Fatal("canonical base refused", e)
	}
	for _, bad := range []string{strings.Replace(string(b), `"phase":"reserved"`, `"phase":"reserved","ph\u0061se":"terminal"`, 1), strings.Replace(string(b), `"fence":null`, `"extra":0`, 1), strings.Replace(string(b), `"actor":"owner"`, `"actor":"\ud800"`, 1), string(b) + `{}`} {
		if _, e := DecodeEvidence([]byte(bad)); e == nil {
			t.Fatal("nonclosed JSON accepted")
		}
	}
	r := baseRun()
	r.Status = "succeeded"
	if ValidateEvidence(Evidence{Run: r}) == nil {
		t.Fatal("reserved success accepted")
	}
	r = observedRun()
	r.Before = sp("2001:4860::1")
	if ValidateEvidence(Evidence{Run: r}) == nil {
		t.Fatal("mixed IP family accepted")
	}
}
func TestEvidenceRecoveryFullImmutableUnknownAndCancellation(t *testing.T) {
	at := "2026-11-18T00:00:00.000000004Z"
	r := preparedRun(t)
	e := Evidence{r, &FullFence{"reserved", r}}
	got, err := RecoverEvidence(e, at)
	if err != nil || got.Run.Status != "unknown" || got.Fence == nil || got.Fence.State != "unknown" || got.Run.Actor != r.Actor || *got.Run.IntentDigest != *r.IntentDigest {
		t.Fatal("recovery lost unknown binding", err)
	}
	again, err := RecoverEvidence(got, "2026-11-18T00:00:01.000000000Z")
	if err != nil || !reflect.DeepEqual(again, got) {
		t.Fatal("unknown recovery altered outcome")
	}
	if e.Run.Status != "running" || e.Fence.State != "reserved" {
		t.Fatal("input mutated")
	}
	got.Run.Target.RecordID = "changed"
	if e.Run.Target.RecordID == "changed" {
		t.Fatal("recovery alias")
	}
	pre, err := RecoverEvidence(Evidence{Run: observedRun()}, at)
	if err != nil || pre.Run.Status != "cancelled" || pre.Run.Code != "interrupted" || pre.Fence != nil || pre.Run.IntentDigest != nil {
		t.Fatal("GET-only recovery invented patch", err)
	}
}
