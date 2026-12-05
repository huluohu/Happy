package core

import (
	"strings"
	"testing"
)

// Independent negative controls for the branch movement: caller validation and
// full serialized capacity must remain before any durable phase.
func TestCapacityProjectionIndependentGuards(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"wrong-index", "invalid_key"},
		{"existing-key", "idempotency_conflict"},
		{"before-content-mismatch", "config_conflict"},
		{"serialized-limit", "storage_limit"},
		{"binding-before-serialized-limit", "approval_binding"},
		{"expired-before-serialized-limit", "approval_expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, _, plan := preflightFixture(t)
			w := &preflightCaptureWriter{}
			g.writer = w
			index := owner.Actor + ":test-key"
			switch tc.name {
			case "wrong-index":
				index = "other:test-key"
			case "existing-key":
				g.state.Keys[index] = "already-used"
			case "before-content-mismatch":
				plan.Before.Target = "127.0.0.1:19999"
			case "serialized-limit", "binding-before-serialized-limit", "expired-before-serialized-limit":
				g.state.Audit = []Audit{{Action: strings.Repeat("x", stateMaxBytes)}}
				if tc.name == "binding-before-serialized-limit" {
					plan.Session = "different"
				}
				if tc.name == "expired-before-serialized-limit" {
					plan.Expires = g.now()
				}
			}
			g.mu.Lock()
			job, err := g.executePlanLocked(owner, plan, "test-key", index)
			g.mu.Unlock()
			if err == nil || err.Error() != tc.want || job.ID != "" || len(w.images) != 0 {
				t.Fatalf("guard %s: err=%v job=%q durable phases=%d", tc.name, err, job.ID, len(w.images))
			}
			if !g.state.Services[0].Enabled || g.state.Version != 128 || len(g.state.Snapshots) != 128 {
				t.Fatal("rejected operation changed configuration")
			}
		})
	}
}
