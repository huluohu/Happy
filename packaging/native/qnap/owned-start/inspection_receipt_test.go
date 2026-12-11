package main

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestOwnedStartRequiresCompleteExactProductInspection(t *testing.T) {
	// The product serializes its typed RecoveryInspection with a JSON
	// Encoder, always including the false journal/grant/apply flags.
	receipt := []byte(`{"mode":"read-only","source":{"format":"enrolled","schema":36,"services":0,"enabledServices":0,"unresolvedJobs":0},"candidate":{"format":"enrolled","schema":36,"services":0,"enabledServices":0,"unresolvedJobs":0},"enrolledFence":true,"pendingJournal":false,"disposition":"enrolled_backup_untrusted","blockers":["independent_authorization_required","qualified_apply_unavailable","candidate_identity_not_authority"],"grantIssued":false,"applyAvailable":false}` + "\n")
	if err := admitInspection(receipt); err != nil {
		t.Fatalf("encoded product receipt refused: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(receipt, &raw); err != nil {
		t.Fatal(err)
	}
	pretty, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := admitInspection(pretty); err != nil {
		t.Fatalf("legitimate whitespace/order variation refused: %v", err)
	}
	for _, tc := range []struct {
		name, old, replacement string
	}{
		{"omitted pending journal", `"pendingJournal":false,`, ""},
		{"omitted grant outcome", `"grantIssued":false,`, ""},
		{"omitted apply outcome", `,"applyAvailable":false`, ""},
		{"null pending journal", `"pendingJournal":false`, `"pendingJournal":null`},
		{"duplicate journal outcome", `"pendingJournal":false`, `"pendingJournal":true,"pendingJournal":false`},
		{"case alias for journal outcome", `"pendingJournal"`, `"PendingJournal"`},
		{"unknown outer field", `"pendingJournal":false`, `"pendingJournal":false,"start":true`},
		{"string journal outcome", `"pendingJournal":false`, `"pendingJournal":"false"`},
		{"null nested unresolved count", `"unresolvedJobs":0`, `"unresolvedJobs":null`},
		{"omitted nested service count", `"enabledServices":0,`, ""},
		{"duplicate nested unresolved count", `"unresolvedJobs":0`, `"unresolvedJobs":1,"unresolvedJobs":0`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := bytes.Replace(receipt, []byte(tc.old), []byte(tc.replacement), 1)
			if bytes.Equal(bad, receipt) {
				t.Fatal("fixture did not change")
			}
			if admitInspection(bad) == nil {
				t.Fatal("incomplete or contradictory product receipt admitted")
			}
		})
	}
}
