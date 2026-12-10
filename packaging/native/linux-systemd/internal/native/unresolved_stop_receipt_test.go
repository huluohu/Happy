package native

import (
	"context"
	"errors"
	"os"
	"reflect"
	"testing"
)

// This RED is coupled to the separate controller-order fixture via its exact
// verified-stop fake transport. No real systemd, product, or supplied state is
// used. A failed final read must not borrow the earlier healthy observation.
type nativeUpgradeUnresolvedReceiptHost struct {
	*nativeUpgradeUnknownOrderHost
	failFinalObservation bool
	finalObservations    int
}

func (h *nativeUpgradeUnresolvedReceiptHost) Observe(ctx context.Context) (HostSnapshot, error) {
	if h.calls > 0 {
		h.finalObservations++
		if h.failFinalObservation {
			return HostSnapshot{}, errors.New("owned_final_observation_unavailable")
		}
	}
	return h.transitionHost.Observe(ctx)
}

func TestNativeUpgradeUnresolvedStopReceiptTruth(t *testing.T) {
	for _, failFinal := range []bool{false, true} {
		name := "verified_stopped"
		if failFinal {
			name = "last_observation_unavailable"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			h, previous := transitionFixture(t)
			next := nextBundle(t, previous.Manifest)
			if out, err := Start(ctx, h, true); err != nil || !out.BootEnabled || !out.ManagementReady {
				t.Fatalf("old ready fixture: %+v %v", out, err)
			}
			h.actions, h.events = nil, nil
			raw, err := os.ReadFile("testdata/inspection-historical-unknown.json")
			if err != nil {
				t.Fatal(err)
			}
			host := &nativeUpgradeUnresolvedReceiptHost{
				nativeUpgradeUnknownOrderHost: &nativeUpgradeUnknownOrderHost{
					transitionHost: h, t: t, input: raw, old: releaseIdentity(bundleRelease(previous)),
				},
				failFinalObservation: failFinal,
			}
			out, err := Upgrade(ctx, host, next)
			if !errors.Is(err, ErrChangesApplied) || !errors.Is(err, errUpgradeUnresolvedJobs) ||
				out.Code != "upgrade_unresolved_jobs" || out.Status != "upgrade_partial" ||
				out.TransactionID == "" || out.BootEnabled || out.ManagementReady || len(out.AllowedActions) != 0 {
				t.Fatalf("known partial refusal or separate action authorization changed: %+v %v", out, err)
			}
			if failFinal {
				if out.StopStatus == "verified_stopped" {
					t.Fatal("earlier snapshot promoted to fresh stop proof despite unavailable final observation")
				}
			} else if out.StopStatus != "verified_stopped" {
				t.Fatalf("user receipt omitted confirmed stopped service: stopStatus=%q", out.StopStatus)
			}
			if host.finalObservations == 0 {
				t.Fatal("no new manager observation after the unresolved inspection")
			}
			if !reflect.DeepEqual(h.actions, []ManagerAction{ManagerDisable, ManagerStop}) || pendingTx(t, h).CandidateMayHaveRun {
				t.Fatal("operator receipt introduced an unapproved action")
			}
		})
	}
}
