package main

import (
	"encoding/json"
	"fmt"
	"testing"
)

// Mirrors the known serialized enrolled recovery report, not a QTS or
// process observation. In particular schema 36 is the current enrolled
// format exercised by the product's recovery inspection regression.
func TestOwnedStartAdmitsExactCurrentProductEnrolledSchemas(t *testing.T) {
	for _, tc := range []struct {
		schema int
		want   bool
	}{
		{0, false}, {1, false}, {2, false}, {3, true}, {12, true},
		{13, false}, {14, false}, {15, false}, {16, true}, {19, true},
		{20, true}, {21, true}, {22, true}, {23, true}, {24, true}, {25, true},
		{26, true}, {27, true}, {28, true}, {29, false}, {30, false},
		{31, true}, {32, true}, {33, true}, {34, true}, {35, true}, {36, true},
		{37, false}, {1000, false},
	} {
		t.Run(fmt.Sprint(tc.schema), func(t *testing.T) {
			row := inspectionRow{Format: "enrolled", Schema: tc.schema}
			raw, err := json.Marshal(inspection{
				Mode: "read-only", Source: row, Candidate: row, Fence: true,
				Disposition: "enrolled_backup_untrusted",
				Blockers: []string{"independent_authorization_required",
					"qualified_apply_unavailable", "candidate_identity_not_authority"},
			})
			if err != nil {
				t.Fatal(err)
			}
			if got := admitInspection(raw); (got == nil) != tc.want {
				t.Fatalf("schema %d accepted=%t; want %t: %v", tc.schema, got == nil, tc.want, got)
			}
		})
	}
}
