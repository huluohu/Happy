package native

import (
	"context"
	"errors"
	"testing"
)

type diagnoseAfterReadReplacementHost struct{ *bootContinuityHost }

func (h *diagnoseAfterReadReplacementHost) Observe(ctx context.Context) (HostSnapshot, error) {
	if len(h.observations) > 0 {
		h.replaced = true
	}
	return h.transitionHost.Observe(ctx)
}

func TestNativeDiagnoseRefusesReplacementAfterVerifiedManagementSample(t *testing.T) {
	ctx := context.Background()
	h, _ := transitionFixture(t)
	if out, err := Start(ctx, h, true); err != nil || !out.ManagementReady {
		t.Fatalf("fixture start: %+v %v", out, err)
	}
	h.events, h.actions, h.fs.events = nil, nil, nil
	a := &diagnoseAfterReadReplacementHost{&bootContinuityHost{transitionHost: h}}
	out, err := Diagnose(ctx, a)
	if !errors.Is(err, ErrOutcomeUnknown) || out.ManagementReady || out.Status != "diagnose_unknown" ||
		len(out.AllowedActions) != 0 || len(h.actions) != 0 {
		t.Fatalf("recycled same-PID process marked ready: %+v %v", out, err)
	}
	if len(a.observations) != 2 || a.observations[0].PID != a.observations[1].PID ||
		a.observations[0].StartTime == a.observations[1].StartTime {
		t.Fatalf("process replacement not sampled: %+v", a.observations)
	}
}
