package main

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
)

func TestACMERenewalOutcomeCLIOnlyAcceptsOnePrivatePolicy(t *testing.T) {
	p := filepath.Join(t.TempDir(), "missing-policy.json")
	for _, args := range [][]string{nil, {"--policy"}, {"--policy", ""}, {"--policy="}, {"--policy=" + p, "--check-live"},
		{"--policy", p, "--policy=" + p}, {"--address=127.0.0.1:1"}, {"--dry-run"}} {
		var out bytes.Buffer
		if err := runACMERenewalOutcome(t.Context(), args, &out); !errors.Is(err, errACMERenewalOutcomeUsage) || out.Len() != 0 {
			t.Fatalf("unexpected output or acceptance for %q: %v %q", args, err, out.String())
		}
	}
	for _, args := range [][]string{{"--policy", p}, {"--policy=" + p}} {
		var out bytes.Buffer
		if err := runACMERenewalOutcome(t.Context(), args, &out); err == nil || err.Error() != "acme_native_renewal_outcome_unavailable" || out.Len() != 0 {
			t.Fatalf("missing policy did not fail closed: %v %q", err, out.String())
		}
	}
}
