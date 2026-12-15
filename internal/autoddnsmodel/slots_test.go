package autoddnsmodel

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

func allMaximumPhases(t *testing.T) []RunEvidence {
	t.Helper()
	full := maximumRun(t)
	out := []RunEvidence{}
	pre := full
	pre.After = nil
	pre.IntentDigest = nil
	pre.PatchPreparedAt = nil
	r := pre
	r.Phase = "reserved"
	r.Status = "running"
	r.Code = "auto_reserved"
	r.FinishedAt = nil
	r.Observation = nil
	r.Before = nil
	out = append(out, r)
	r = pre
	r.Phase = "observing"
	r.Status = "running"
	r.Code = "auto_observing"
	r.FinishedAt = nil
	out = append(out, r)
	r = full
	r.Phase = "patch_prepared"
	r.Status = "running"
	r.Code = "auto_patch_prepared"
	r.FinishedAt = nil
	out = append(out, r)
	r = pre
	r.Phase = "terminal"
	r.Status = "no_op"
	r.Code = "auto_noop"
	r.Before = sp(r.Observation.Address)
	r.After = sp(r.Observation.Address)
	out = append(out, r)
	r = full
	r.Status = "succeeded"
	r.Code = "auto_verified"
	out = append(out, r)
	for _, code := range []string{"discovery_unavailable", "provider_read_unavailable", "auto_capacity"} {
		r = pre
		r.Status = "failed"
		r.Code = code
		out = append(out, r)
	}
	for _, code := range []string{"cancelled", "interrupted", "clock_rollback"} {
		r = pre
		r.Status = "cancelled"
		r.Code = code
		out = append(out, r)
	}
	r = full
	r.Status = "cancelled"
	r.Code = "pre_send_cancelled"
	out = append(out, r)
	for _, code := range []string{"auto_provider_unknown", "persistence_uncertain", "interrupted", "clock_rollback", "authority_revoked"} {
		r = full
		r.Status = "unknown"
		r.Code = code
		out = append(out, r)
	}
	return out
}
func matchingFence(r RunEvidence) *FullFence {
	if r.Phase == "patch_prepared" {
		return &FullFence{"reserved", r}
	}
	if r.Status == "unknown" {
		return &FullFence{"unknown", r}
	}
	return nil
}
func TestSlotsEveryMaximumPhaseAndCanonicalRoundTrip(t *testing.T) {
	for _, r := range allMaximumPhases(t) {
		t.Run(r.Phase+"_"+r.Code, func(t *testing.T) {
			if e := ValidateEvidence(Evidence{r, matchingFence(r)}); e != nil {
				t.Fatal("invalid maximum fixture", e)
			}
			b, e := EncodeRunSlot(&r)
			if e != nil || len(b) != 4096 {
				t.Fatalf("full run not exactly4096 %d %v", len(b), e)
			}
			got, e := DecodeRunSlot(b)
			if e != nil || !reflect.DeepEqual(got, &r) {
				t.Fatal("run record lost", e)
			}
			f := matchingFence(r)
			fb, e := EncodeFenceSlot(f)
			if e != nil || len(fb) != 4096 {
				t.Fatal("full fence not4096", e)
			}
			fg, e := DecodeFenceSlot(fb)
			if e != nil || !reflect.DeepEqual(fg, f) {
				t.Fatal("fence record lost", e)
			}
			rb, _ := json.Marshal(r)
			rawFence, _ := json.Marshal(f)
			t.Logf("BOUNDS run=%d fence=%d", len(rb), len(rawFence))
		})
	}
	for _, kind := range []string{"run", "fence"} {
		var b []byte
		var e error
		if kind == "run" {
			b, e = EncodeRunSlot(nil)
		} else {
			b, e = EncodeFenceSlot(nil)
		}
		if e != nil || len(b) != 4096 {
			t.Fatal("empty preallocated slot failed", kind, e)
		}
	}
}
func TestSlotsRejectNoncanonicalAndWrongKind(t *testing.T) {
	r := maximumRun(t)
	b, e := EncodeRunSlot(&r)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = DecodeFenceSlot(b); e == nil {
		t.Fatal("run decoded as fence")
	}
	for i, bad := range [][]byte{append(append([]byte{}, b...), ' '), b[:4095], bytes.Replace(b, []byte(`"format":1`), []byte(`"format":2`), 1), bytes.Replace(b, []byte(`"kind":"run"`), []byte(`"kind":"run","k\u0069nd":"run"`), 1), bytes.Replace(b, []byte(`"padding":" `), []byte(`"padding":"x`), 1), bytes.Replace(b, []byte(`"padding":"      `), []byte(`"padding":"\u0020`), 1)} {
		if _, e = DecodeRunSlot(bad); e == nil {
			t.Fatalf("invalid canonical bytes %d accepted", i)
		}
	}
	// Equivalent JSON with altered object whitespace and compensated padding.
	bad := bytes.Replace(b, []byte(`"format":1,`), []byte(`"format":1, `), 1)
	bad = bytes.Replace(bad, []byte(`"padding":" `), []byte(`"padding":"`), 1)
	if len(bad) != 4096 {
		t.Fatal("bad test fixture width")
	}
	if _, e = DecodeRunSlot(bad); e == nil {
		t.Fatal("noncanonical whitespace accepted")
	}
	r.Actor = r.Actor + "x"
	if _, e = EncodeRunSlot(&r); e == nil {
		t.Fatal("oversized valid-field contract silently truncated")
	}
}
func TestSlotsActualRawJSONEnvelopeSizeAndRecovery(t *testing.T) {
	empty, e := EncodeRunSlot(nil)
	if e != nil {
		t.Fatal(e)
	}
	fempty, e := EncodeFenceSlot(nil)
	if e != nil {
		t.Fatal(e)
	}
	type outer struct {
		Runs   []json.RawMessage `json:"runs"`
		Fences []json.RawMessage `json:"fences"`
	}
	s := outer{Runs: make([]json.RawMessage, 258), Fences: make([]json.RawMessage, 128)}
	for i := range s.Runs {
		s.Runs[i] = empty
	}
	for i := range s.Fences {
		s.Fences[i] = fempty
	}
	before, e := json.Marshal(s)
	if e != nil {
		t.Fatal(e)
	}
	r := maximumRun(t)
	run, e := EncodeRunSlot(&r)
	if e != nil {
		t.Fatal(e)
	}
	fence, e := EncodeFenceSlot(&FullFence{"unknown", r})
	if e != nil {
		t.Fatal(e)
	}
	for i := range s.Runs {
		s.Runs[i] = run
	}
	for i := range s.Fences {
		s.Fences[i] = fence
	}
	after, e := json.Marshal(s)
	if e != nil || len(after) != len(before) {
		t.Fatalf("actual raw outer grew empty→maximum %d %d %v", len(before), len(after), e)
	}
	if !bytes.Contains(after, []byte(`"runs":[{"format":1`)) {
		t.Fatal("raw objects became strings/base64")
	}
	t.Logf("ACTUAL_ENVELOPE bytes=%d slotSubtotal=%d overhead=%d", len(after), 386*4096, len(after)-386*4096)
	for _, r := range allMaximumPhases(t) {
		src := Evidence{r, matchingFence(r)}
		rec, e := RecoverEvidence(src, "9999-12-31T23:59:59.999999999Z")
		if e != nil {
			t.Fatal(e)
		}
		a, _ := EncodeRunSlot(&src.Run)
		b, e := EncodeRunSlot(&rec.Run)
		if e != nil || len(a) != len(b) {
			t.Fatal("recovery changed slot size", e)
		}
	}
}
