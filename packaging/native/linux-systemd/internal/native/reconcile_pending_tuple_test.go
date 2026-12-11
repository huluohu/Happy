package native

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestNativePendingReconcileOnlySuggestsCompleteReadyForSameOwnedProcess(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		name := "stable"
		if replaced {
			name = "same_pid_replaced"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			h, _ := transitionFixture(t)
			h.fail, h.unknown = ManagerStart, true
			pending, e := Start(ctx, h, false)
			if !errors.Is(e, ErrOutcomeUnknown) || pending.TransactionID == "" {
				t.Fatalf("missing pending start: %+v %v", pending, e)
			}
			h.fail = ""
			if _, e = h.Manager(ctx, ManagerStart); e != nil {
				t.Fatal(e)
			}
			h.actions, h.events, h.fs.events = nil, nil, nil
			witness := &bootContinuityHost{transitionHost: h}
			var observed ControllerHost = witness
			if replaced {
				observed = &diagnoseAfterReadReplacementHost{witness}
			}
			out, err := Reconcile(ctx, observed, pending.TransactionID)
			if replaced {
				if !errors.Is(err, ErrOutcomeUnknown) || out.ManagementReady || len(out.AllowedActions) != 0 {
					t.Fatalf("stale complete-ready advice: %+v %v", out, err)
				}
			} else if err != nil || !out.ManagementReady || !slices.Contains(out.AllowedActions, CompleteReady) {
				t.Fatalf("lost valid read-only advice: %+v %v", out, err)
			}
			if len(witness.observations) != 2 || len(h.actions) != 0 {
				t.Fatalf("wrong observation or manager workflow: %+v %v", witness.observations, h.actions)
			}
		})
	}
}
