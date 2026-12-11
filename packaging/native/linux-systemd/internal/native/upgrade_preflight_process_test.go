package native

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type upgradePreflightReplacedProcessHost struct{ *bootContinuityHost }

func (h *upgradePreflightReplacedProcessHost) InspectAsService(ctx context.Context, r Release, o Owner) (Inspection, error) {
	observed, err := h.transitionHost.InspectAsService(ctx, r, o)
	h.replaced = true
	return observed, err
}
func TestNativeUpgradePreflightRefusesReplacedOldProcessAfterSchemaObservation(t *testing.T) {
	ctx := context.Background()
	h, old := transitionFixture(t)
	next := nextBundle(t, old.Manifest)
	if out, err := Start(ctx, h, true); err != nil || !out.ManagementReady {
		t.Fatalf("fixture start: %+v %v", out, err)
	}
	h.actions, h.events, h.fs.events = nil, nil, nil
	a := &upgradePreflightReplacedProcessHost{&bootContinuityHost{transitionHost: h}}
	result, err := Preflight(ctx, a, "upgrade", InstallRequest{Bundle: next, ServiceUser: goodOwner().Name})
	if !errors.Is(err, errUpgradeSchemaObservationUnknown) || result.Status != "refused" || result.TransactionID != "" ||
		len(result.AllowedActions) != 0 || len(h.actions) != 0 {
		t.Fatalf("stale process admitted: %+v %v", result, err)
	}
	if len(a.observations) != 2 || a.observations[0].PID != a.observations[1].PID || a.observations[0].StartTime == a.observations[1].StartTime {
		t.Fatalf("wrong witness samples: %+v", a.observations)
	}
	for _, event := range h.fs.events {
		for _, prefix := range []string{"create:", "mkdir:", "rename:", "remove:", "filesync:", "dirsync:", "lock:"} {
			if strings.HasPrefix(event, prefix) {
				t.Fatalf("preflight mutated or locked: %s", event)
			}
		}
	}
}
