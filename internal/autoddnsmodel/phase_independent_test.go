package autoddnsmodel

import (
	"encoding/json"
	"reflect"
	"testing"
)

// Reuses author's valid fixture only; mutations and recursive closure walk are independent.
func TestIndependentEveryEvidenceFieldIsRequired(t *testing.T) {
	r := preparedRun(t)
	raw, err := EncodeEvidence(Evidence{r, &FullFence{"reserved", r}})
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if json.Unmarshal(raw, &root) != nil {
		t.Fatal("fixture")
	}
	var walk func(map[string]any, string)
	walk = func(m map[string]any, path string) {
		for k, v := range m {
			delete(m, k)
			b, _ := json.Marshal(root)
			if _, e := DecodeEvidence(b); e == nil {
				t.Errorf("missing %s/%s accepted", path, k)
			}
			m[k] = v
			if child, ok := v.(map[string]any); ok {
				walk(child, path+"/"+k)
			}
		}
	}
	walk(root, "")
}
func TestIndependentRecoveryPointerIsolationAndOneNanosecondRollback(t *testing.T) {
	r := preparedRun(t)
	in := Evidence{r, &FullFence{"reserved", r}}
	out, err := RecoverEvidence(in, "2026-11-18T00:00:00.000000002Z")
	if err != nil {
		t.Fatal(err)
	}
	if out.Run.Code != "clock_rollback" || out.Run.Status != "unknown" || *out.Run.FinishedAt != *r.PatchPreparedAt {
		t.Fatal("1ns rollback lost")
	}
	original, _ := json.Marshal(in)
	out.Run.Observation.Address = "9.9.9.9"
	*out.Run.Before = "4.4.4.4"
	*out.Run.IntentDigest = "changed"
	after, _ := json.Marshal(in)
	if !reflect.DeepEqual(original, after) {
		t.Fatal("recovery output aliases input pointers")
	}
}
func TestIndependentPreparedTimingCannotPrecedeObservation(t *testing.T) {
	r := preparedRun(t)
	r.PatchPreparedAt = sp("2026-11-18T00:00:00.000000001Z")
	if ValidateEvidence(Evidence{r, &FullFence{"reserved", r}}) == nil {
		t.Fatal("patch timestamp before discovery accepted")
	}
	r = preparedRun(t)
	r.Phase = "terminal"
	r.Status = "cancelled"
	r.Code = "cancelled"
	r.FinishedAt = sp("2026-11-18T00:00:00.000000004Z")
	if ValidateEvidence(Evidence{Run: r}) == nil {
		t.Fatal("ordinary cancellation discarded possible PATCH fence")
	}
}
