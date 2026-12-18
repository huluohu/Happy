package native

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestDiagnosticsArePrivateAndReadOnly(t *testing.T) {
	for _, online := range []bool{false, true} {
		t.Run(map[bool]string{true: "online", false: "offline"}[online], func(t *testing.T) {
			h, _ := retainedFixture(t)
			if online {
				if _, e := Start(context.Background(), h, false); e != nil {
					t.Fatal(e)
				}
			}
			h.events = nil
			h.fs.events = nil
			out, e := Diagnose(context.Background(), h)
			if e != nil {
				t.Fatal(out, e)
			}
			raw, _ := json.Marshal(out)
			for _, s := range []string{"distinct-secret", "backup-secret-hash", "preserve identity", "business.example", "private-key"} {
				if strings.Contains(string(raw), s) {
					t.Fatal("private output", s)
				}
			}
			assertReadOnly(t, h)
			for _, event := range h.fs.events {
				if strings.HasPrefix(event, "open:"+ProductionPaths().Data+"/") {
					t.Fatal("diagnose opened private product file", event)
				}
			}
		})
	}
}

type privateErrorHost struct {
	ControllerHost
	unknown bool
}

func (h privateErrorHost) Observe(context.Context) (HostSnapshot, error) {
	e := errors.New("distinct-secret-state business.example backup-secret-hash")
	if h.unknown {
		e = uncertainOutcome(e)
	}
	return HostSnapshot{}, e
}
func TestDiagnosticsRedactsErrorsAndPreservesUnknown(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		out, e := Diagnose(context.Background(), privateErrorHost{unknown: unknown})
		if e == nil || errors.Is(e, ErrOutcomeUnknown) != unknown {
			t.Fatal(out, e)
		}
		raw, _ := json.Marshal(out)
		if strings.Contains(string(raw)+e.Error(), "secret") || strings.Contains(e.Error(), "business.example") {
			t.Fatal("private error reflected")
		}
	}
}
func TestDiagnosticsRunningWithFailedHealthNeverReportsStopped(t *testing.T) {
	ctx := context.Background()
	h, _ := retainedFixture(t)
	if out, err := Start(ctx, h, true); err != nil || !out.ManagementReady || !out.BootEnabled {
		t.Fatal(out, err)
	}
	pid := h.snap.Unit.MainPID
	if pid == 0 || h.snap.Unit.ActiveState != "active" || h.snap.Unit.SubState != "running" {
		t.Fatal("fixture not running")
	}
	h.events, h.actions, h.fs.events = nil, nil, nil
	h.notReady = true
	out, err := Diagnose(ctx, h)
	if err == nil || errors.Is(err, ErrOutcomeUnknown) || out.Status != "refused" ||
		out.Code != "manual_recovery_required" || out.ManagementReady || !out.BootEnabled ||
		len(out.AllowedActions) != 0 {
		t.Fatalf("failed health sample misreported: %+v %v", out, err)
	}
	if len(h.events) != 1 || !strings.HasPrefix(h.events[0], "health:") {
		t.Fatalf("expected one health sample, got %v", h.events)
	}
	h.notReady = false
	out, err = Diagnose(ctx, h)
	if err != nil || out.Status != "running_management_ready" || !out.ManagementReady ||
		!out.BootEnabled || h.snap.Unit.MainPID != pid || len(h.actions) != 0 {
		t.Fatalf("fresh diagnostic did not confirm the original running service: %+v %v", out, err)
	}
	assertReadOnly(t, h)
}

func TestDiagnosticsAfterOrdinaryStopReportsStopped(t *testing.T) {
	h, _ := retainedFixture(t)
	if _, e := Start(context.Background(), h, true); e != nil {
		t.Fatal(e)
	}
	if _, e := Stop(context.Background(), h); e != nil {
		t.Fatal(e)
	}
	h.events = nil
	h.fs.events = nil
	out, e := Diagnose(context.Background(), h)
	if e != nil || out.ManagementReady || out.Status != "stopped_same_release" || !out.BootEnabled {
		t.Fatal(out, e)
	}
	assertReadOnly(t, h)
}

func TestDiagnoseReportsInstallIDOnlyForVerifiedRetainedData(t *testing.T) {
	ctx := context.Background()
	observedID := func(out Outcome) string {
		t.Helper()
		raw, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		var result map[string]any
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		switch v := result["retainedInstallID"].(type) {
		case string:
			return v
		case nil:
			return ""
		default:
			t.Fatalf("unexpected retained installation identifier type %T", v)
			return ""
		}
	}
	t.Run("retained", func(t *testing.T) {
		h, _ := retainedFixture(t)
		installID := publicGate(t, h.transitionHost).InstallID
		removed, err := Uninstall(ctx, h)
		if err != nil || removed.TransactionID == installID {
			t.Fatal(removed, err)
		}
		h.events, h.actions, h.fs.events = nil, nil, nil
		got, err := Diagnose(ctx, h)
		if err != nil || got.Status != "removed_data_retained" || got.TransactionID != removed.TransactionID ||
			observedID(got) != installID {
			t.Fatal(got, err, "missing original install ID needed for --reuse-retained")
		}
		assertReadOnly(t, h)
	})
	t.Run("not removed", func(t *testing.T) {
		h, _ := retainedFixture(t)
		got, err := Diagnose(ctx, h)
		if err != nil || observedID(got) != "" {
			t.Fatal(got, err)
		}
		h.fail = ManagerReload
		removed, err := Uninstall(ctx, h)
		if err == nil || removed.TransactionID == "" {
			t.Fatal(removed, err)
		}
		h.fail = ""
		got, err = Diagnose(ctx, h)
		if err != nil || !got.RetainedData || observedID(got) != "" {
			t.Fatal("reported reuse ID before terminal removal", got, err)
		}
	})
}
