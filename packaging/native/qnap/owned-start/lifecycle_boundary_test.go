package main

import (
	"strings"
	"testing"
)

// A stock QDK settlement result is not app lifecycle evidence: the stock
// installer can still settle successfully after the service callback refuses.
// Keep this helper read-only rather than accepting a lifecycle verb or treating
// an external status string as a start grant.
func TestOwnedStartCLIRejectsLifecycleAndManagerEvidence(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
	}{
		{"stock start callback", []string{"start"}},
		{"stock stop callback", []string{"stop"}},
		{"stock status callback", []string{"status"}},
		{"stock restart callback", []string{"restart"}},
		{"apply", []string{"--apply", "/not-a-review", strings.Repeat("0", 64)}},
		{"manager enabled is not a review", []string{"--check-start", "manager=enabled", strings.Repeat("0", 64)}},
		{"settlement text is not a digest", []string{"--check-start", "/not-a-review", "status-settlement=ok"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := run(tt.args); err == nil {
				t.Fatal("read-only owned-start accepted a lifecycle action or a manager assertion")
			}
		})
	}
}
