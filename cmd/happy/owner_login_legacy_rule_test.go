package main

import (
	"fmt"
	"testing"
)

func TestOwnerTCPRuleReadbackRecognizesOnlyExplicitTCPOrLegacyOmission(t *testing.T) {
	enabled := false
	expected := ownerTCPRule{
		Kind: "tcp", Name: "retained", Listen: "127.0.0.1:12801",
		Target: "127.0.0.1:12802", Enabled: &enabled,
	}
	for _, tc := range []struct {
		name, field string
		want        bool
	}{
		{"legacy omitted kind", "", true},
		{"explicit TCP", `,"kind":"tcp"`, true},
		{"explicit empty", `,"kind":""`, false},
		{"null kind", `,"kind":null`, false},
		{"UDP", `,"kind":"udp"`, false},
		{"unknown", `,"kind":"future"`, false},
		{"wrong address", `,"target":"127.0.0.1:12345"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := []byte(fmt.Sprintf(`{"services":[{"name":"retained","listen":"127.0.0.1:12801","target":"127.0.0.1:12802","enabled":false%s}]}`, tc.field))
			if got := ownerTCPRuleMatches(out, expected); got != tc.want {
				t.Fatalf("readback match = %t, want %t", got, tc.want)
			}
		})
	}
	if ownerTCPRuleMatches([]byte(`{"services":[{"name":"retained","listen":"127.0.0.1:12801","target":"127.0.0.1:12802","enabled":false},{"name":"retained","listen":"127.0.0.1:12801","target":"127.0.0.1:12802","enabled":false,"kind":"tcp"}]}`), expected) {
		t.Fatal("duplicate rule must not be accepted")
	}
}
