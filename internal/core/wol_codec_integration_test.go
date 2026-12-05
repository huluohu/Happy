package core

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestWOLJobAliasWithoutMetadataFailsClosed(t *testing.T) {
	for _, raw := range []string{`{"Operation":"wol.send"}`, `{"OPERATION":"wol.send"}`, `{"operation":"other","Operation":"wol.send"}`} {
		var j Job
		if err := json.Unmarshal([]byte(raw), &j); err == nil {
			t.Errorf("malformed standalone WoL job decoded: %s", raw)
		}
	}
	// Legacy non-WoL behavior is deliberately unchanged.
	var j Job
	if err := json.Unmarshal([]byte(`{"Operation":"legacy","unknownLegacyField":true}`), &j); err != nil || j.Operation != "legacy" {
		t.Fatalf("legacy behavior changed: %+v %v", j, err)
	}
}

func TestWOLJobExactOperationCannotBeHiddenByAlias(t *testing.T) {
	var j Job
	if err := json.Unmarshal([]byte(`{"operation":"wol.send","Operation":"legacy"}`), &j); err == nil {
		t.Fatal("alias hid strict WoL classification")
	}
}

// Synthetic adapter only. The old name is now a different passive kind; no
// current old WoL profile or MAC-based read permission is assumed.
func TestWOLUnknownOldKindNewProfileExplicitReview(t *testing.T) {
	g, p, f, old := wolUnknown(t)
	s := wolSpec()
	s.Enabled = false
	saveWOL(t, g, p, s)
	saveWOL(t, g, p, Spec{Kind: "stun", Name: s.Name, STUN: &STUNConfig{Server: "127.0.0.1:3478", TimeoutMS: 500, Attempts: 1}})
	current := wolSpec()
	current.Name = "current-device"
	saveWOL(t, g, p, current)
	before := f.writes.Load()
	if _, e := g.PreviewWOLSend(p, current.Name, ""); e == nil || e.Error() != "wol_ack_required" {
		t.Fatal("history no longer requires review", e)
	}
	read, e := g.ReadWOLSend(p, old.ID)
	if e != nil || read.UnknownReview == nil || read.Job.Service != s.Name || read.Job.Status != "unknown" {
		t.Fatal(read, e)
	}
	ack, e := g.AcknowledgeWOLUnknown(p, read.UnknownReview.ID)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.PreviewWOLSend(p, current.Name, ack.ID)
	if e != nil || plan.WOL.Frontier.UnknownCount != 1 || plan.WOL.Frontier.LatestUnknownJobID != old.ID || !plan.WOL.UnknownAcknowledged {
		t.Fatal(plan, e)
	}
	if f.writes.Load() != before {
		t.Fatal("review/ack/preview sent a packet")
	}
	state, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	retained := false
	for _, j := range state.Jobs {
		if j.ID == old.ID {
			retained = j.Status == "unknown"
		}
	}
	if !retained {
		t.Fatal("old unknown was resolved")
	}
	raw, _ := json.Marshal(g.state)
	inspection := inspectRecoveryState(raw)
	if inspection.Schema != 18 || inspection.UnresolvedJobs != 1 {
		t.Fatal(inspection)
	}
}

// A WoL-only codec must not turn legacy partial decoding into replacement.
func TestWOLSpecCodecPreservesLegacyReuse(t *testing.T) {
	for _, tc := range []struct {
		name  string
		raw   string
		clear bool
	}{
		{"omitted-policy", `{}`, false},
		{"explicit-null-policy", `{"httpTransfer":null}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := transferSpecFixture()
			want := copySpec(got)
			if tc.clear {
				want.HTTPTransfer = nil
			}
			if err := json.Unmarshal([]byte(tc.raw), &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("legacy decode discarded omitted fields: got %+v, want %+v", got, want)
			}
			if err := validate(got); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Previously populated receivers cannot supply required fields absent on wire.
func TestWOLSpecCodecCannotInheritRequiredFields(t *testing.T) {
	raw, err := json.Marshal(wolSpec())
	if err != nil {
		t.Fatal(err)
	}
	for _, missing := range []string{"kind", "name", "enabled", "wol"} {
		t.Run(missing, func(t *testing.T) {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatal(err)
			}
			delete(fields, missing)
			partial, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			got := wolSpec()
			if err := json.Unmarshal(partial, &got); err == nil {
				t.Fatalf("inherited required %s from receiver", missing)
			}
		})
	}
	for _, partial := range []string{`{}`, `{"name":"other"}`} {
		got := wolSpec()
		if err := json.Unmarshal([]byte(partial), &got); err == nil {
			t.Errorf("partial WoL receiver accepted: %s", partial)
		}
	}
}

func TestWOLSpecCodecCompleteInputReplacesLegacyReceiver(t *testing.T) {
	want := wolSpec()
	raw, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	got := transferSpecFixture()
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("complete WoL inherited legacy fields: got %+v, want %+v", got, want)
	}
}
