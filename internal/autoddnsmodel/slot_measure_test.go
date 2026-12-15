package autoddnsmodel

import (
	"encoding/json"
	"strings"
	"testing"
)

func maximumRun(t *testing.T) RunEvidence {
	t.Helper()
	r := preparedRun(t)
	r.Revision = MaxCounter
	r.RunSeq = MaxCounter
	r.ConfigVersion = 1 << 60
	r.Actor = strings.Repeat("<", 128)
	r.Service = strings.Repeat("&", 128)
	r.Target.CredentialRef = strings.Repeat("a", 32)
	r.Target.RecordName = strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	r.Target.RecordType = "AAAA"
	r.DueAt = "9999-12-31T23:59:59.999999995Z"
	r.StartedAt = "9999-12-31T23:59:59.999999996Z"
	r.Observation = &ObservationEvidence{"ipify-ipv6-v1", "ipv6", "2606:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "9999-12-31T23:59:59.999999997Z"}
	r.Before = sp("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
	r.After = sp(r.Observation.Address)
	r.PatchPreparedAt = sp("9999-12-31T23:59:59.999999998Z")
	r.Phase = "terminal"
	r.Status = "unknown"
	r.Code = "persistence_uncertain"
	r.FinishedAt = sp("9999-12-31T23:59:59.999999999Z")
	d, e := IntentDigestFor(r)
	if e != nil {
		t.Fatal(e)
	}
	r.IntentDigest = &d
	return r
}
func TestMeasureMaximumEvidenceEncoding(t *testing.T) {
	r := maximumRun(t)
	e := Evidence{r, &FullFence{"unknown", r}}
	if err := ValidateEvidence(e); err != nil {
		t.Fatal("max legal evidence rejected", err)
	}
	b, _ := json.Marshal(r)
	f, _ := json.Marshal(e.Fence)
	whole, err := EncodeEvidence(e)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("MEASURE run=%d fence=%d duplicatedEvidence=%d actorRaw=%d actorEscaped=%d name=%d", len(b), len(f), len(whole), len(r.Actor), len(strings.Repeat(`\u003c`, 128)), len(r.Target.RecordName))
	if len(b) <= 2048 || len(f) <= 2048 {
		t.Fatal("counterexample to guessed2KiB missing")
	}
	// `<`, `>` and `&` use6bytes per1rawbyte; other validUTF8 costs <=6/rawbyte.
	for _, ch := range []string{"<", ">", "&", "\\", "\"", "中"} {
		v := r
		v.Actor = strings.Repeat(ch, 128/len(ch))
		v.Service = v.Actor
		d, _ := IntentDigestFor(v)
		v.IntentDigest = &d
		raw, _ := json.Marshal(v)
		if len(raw) > len(b) {
			t.Fatalf("escape bound exceeded by %q", ch)
		}
	}
}
