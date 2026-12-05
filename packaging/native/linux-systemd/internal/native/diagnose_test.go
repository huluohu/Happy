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
