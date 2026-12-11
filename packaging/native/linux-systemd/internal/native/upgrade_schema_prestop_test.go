package native

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestNativeUpgradeRefusesUnqualifiedAppSchemaBeforeStop(t *testing.T) {
	ctx := context.Background()
	h, previous := transitionFixture(t)
	next := nextBundle(t, previous.Manifest)
	if out, err := Start(ctx, h, true); err != nil || !out.ManagementReady {
		t.Fatalf("fixture start: %+v %v", out, err)
	}
	h.actions, h.events, h.fs.events = nil, nil, nil
	raw, err := os.ReadFile("testdata/inspection-historical-unknown.json")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(raw, []byte(`"schema":`)) != 2 {
		t.Fatal("inspection fixture changed")
	}
	report, err := ParseInspection(raw)
	if err != nil {
		t.Fatal(err)
	}
	report.Source.Schema, report.Candidate.Schema = 36, 36
	for _, run := range []func(ControllerHost) (Outcome, error){
		func(a ControllerHost) (Outcome, error) {
			return Preflight(ctx, a, "upgrade", InstallRequest{Bundle: next, ServiceUser: goodOwner().Name})
		},
		func(a ControllerHost) (Outcome, error) { return Upgrade(ctx, a, next) },
	} {
		a := &unqualifiedSchemaHost{transitionHost: h, result: report}
		pid := h.snap.Unit.MainPID
		out, err := run(a)
		if !errors.Is(err, errNativeStateSchemaUnqualified) || out.Code != "native_state_schema_unqualified" ||
			out.Status != "refused" || out.TransactionID != "" || a.calls != 1 || len(h.actions) != 0 ||
			h.snap.Unit.MainPID != pid || h.snap.Unit.UnitFileState != "enabled" {
			t.Fatalf("pre-stop refusal: %+v %v, calls=%d manager=%v", out, err, a.calls, h.actions)
		}
	}
}

type unqualifiedSchemaHost struct {
	*transitionHost
	result  Inspection
	failure error
	calls   int
}

func (h *unqualifiedSchemaHost) InspectAsService(context.Context, Release, Owner) (Inspection, error) {
	h.calls++
	return h.result, h.failure
}

// The real product wraps a concurrent source overwrite as failed inspection.
// A successful subprocess output with a claim-bearing projection is also not
// a usable observation; neither case may trigger a native maintenance action.
func TestNativeUpgradeUnavailableLiveObservationDoesNotStop(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		result  Inspection
		failure error
	}{
		{name: "concurrent_source_replaced", failure: errors.New("recovery_source_changed")},
		{name: "credentialed_inspector_failed", failure: errors.New("descriptor_command_failed")},
		{name: "claim_bearing_projection", result: func() Inspection { i := enrolledInspection(0); i.ApplyAvailable = true; return i }()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, old := transitionFixture(t)
			next := nextBundle(t, old.Manifest)
			if out, err := Start(ctx, h, true); err != nil || !out.ManagementReady {
				t.Fatalf("fixture start: %+v %v", out, err)
			}
			before := h.snap.Unit
			h.actions, h.events, h.fs.events = nil, nil, nil
			a := &unqualifiedSchemaHost{transitionHost: h, result: tc.result, failure: tc.failure}
			out, err := Preflight(ctx, a, "upgrade", InstallRequest{Bundle: next, ServiceUser: goodOwner().Name})
			if !errors.Is(err, errUpgradeSchemaObservationUnknown) || out.Status != "refused" ||
				out.Code != "upgrade_schema_observation_unknown" || out.TransactionID != "" || len(out.AllowedActions) != 0 ||
				a.calls != 1 || len(h.actions) != 0 || h.snap.Unit.MainPID != before.MainPID {
				t.Fatalf("unverified observation: %+v %v actions=%v", out, err, h.actions)
			}
			for _, event := range h.fs.events {
				for _, mutation := range []string{"create:", "mkdir:", "rename:", "remove:", "filesync:", "dirsync:", "lock:"} {
					if strings.HasPrefix(event, mutation) {
						t.Fatalf("preflight mutated or locked: %s", event)
					}
				}
			}
		})
	}
}

type cancelledSchemaSampleHost struct {
	*transitionHost
	cancel context.CancelFunc
	calls  int
}

func (h *cancelledSchemaSampleHost) InspectAsService(context.Context, Release, Owner) (Inspection, error) {
	h.calls++
	h.cancel()
	// Real command can just finish as cancellation arrives; even valid
	// output from the pinned inspector must not authorize mutation.
	return enrolledInspection(0), nil
}

func TestNativeUpgradeCancelledAtLiveInspectorReturnDoesNotWriteOrStop(t *testing.T) {
	for _, preflight := range []bool{true, false} {
		name := "upgrade"
		if preflight {
			name = "preflight"
		}
		t.Run(name, func(t *testing.T) {
			h, old := transitionFixture(t)
			next := nextBundle(t, old.Manifest)
			if out, err := Start(context.Background(), h, true); err != nil || !out.ManagementReady {
				t.Fatalf("fixture start: %+v %v", out, err)
			}
			pid := h.snap.Unit.MainPID
			h.actions, h.events, h.fs.events = nil, nil, nil
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			a := &cancelledSchemaSampleHost{transitionHost: h, cancel: cancel}
			var out Outcome
			var err error
			if preflight {
				out, err = Preflight(ctx, a, "upgrade", InstallRequest{Bundle: next, ServiceUser: goodOwner().Name})
			} else {
				out, err = Upgrade(ctx, a, next)
			}
			if !errors.Is(err, context.Canceled) || out.Status != "refused" || out.Code != "upgrade_schema_observation_unknown" ||
				out.TransactionID != "" || len(out.AllowedActions) != 0 || a.calls != 1 || len(h.actions) != 0 ||
				h.snap.Unit.MainPID != pid || h.snap.Unit.UnitFileState != "enabled" {
				t.Fatalf("cancelled observation authorized work: %+v %v manager=%v", out, err, h.actions)
			}
			for _, event := range h.fs.events {
				for _, mutation := range []string{"create:", "mkdir:", "rename:", "remove:", "filesync:", "dirsync:"} {
					if strings.HasPrefix(event, mutation) {
						t.Fatalf("durable change after cancelled observation: %s", event)
					}
				}
			}
		})
	}
}

// The early schema probe is only for a materially different successor.  An
// exact already-installed artifact is a no-op, not schema compatibility proof.
func TestNativeExactInstalledUpgradeRemainsNoOpWithoutSchemaObservation(t *testing.T) {
	ctx := context.Background()
	h, installed := transitionFixture(t)
	host := &unqualifiedSchemaHost{transitionHost: h, failure: errors.New("unexpected live inspection")}
	for _, run := range []struct {
		name, want string
		invoke     func(ControllerHost) (Outcome, error)
	}{
		{"preflight", "preflight_passed", func(a ControllerHost) (Outcome, error) {
			return Preflight(ctx, a, "upgrade", InstallRequest{Bundle: installed, ServiceUser: goodOwner().Name})
		}},
		{"upgrade", "already_installed", func(a ControllerHost) (Outcome, error) { return Upgrade(ctx, a, installed) }},
	} {
		t.Run(run.name, func(t *testing.T) {
			h.actions, h.events, h.fs.events = nil, nil, nil
			out, err := run.invoke(host)
			if err != nil || out.Status != run.want || out.TransactionID != "" || len(out.AllowedActions) != 0 ||
				host.calls != 0 || len(h.actions) != 0 {
				t.Fatalf("same artifact started or probed, or claimed transaction: %+v %v", out, err)
			}
			for _, event := range h.fs.events {
				for _, mutation := range []string{"create:", "mkdir:", "rename:", "remove:", "filesync:", "dirsync:"} {
					if strings.HasPrefix(event, mutation) {
						t.Fatalf("same artifact changed durable state: %s", event)
					}
				}
			}
		})
	}
}
