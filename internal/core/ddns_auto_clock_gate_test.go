package core

import (
	"bytes"
	"errors"
	"happy.local/happy/internal/autoddnsmodel"
	"os"
	"testing"
	"time"
)

func observeClockForTest(g *Gateway, now time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.commitAutoClockObservationLocked(now)
}

func TestAutoDNSClockObservationNoRunSurvivesColdOpen(t *testing.T) {
	g, path := autoFormalGateway(t)
	if _, err := g.commitAutoReplacementLocked(autoFixtureDomain(t)); err != nil {
		t.Fatal(err)
	}
	before, err := load(path)
	if err != nil {
		t.Fatal(err)
	}
	start, err := autoddnsmodel.ParseUTC(autoFixtureClock)
	if err != nil {
		t.Fatal(err)
	}
	observed := start.Add(time.Nanosecond)
	if err := observeClockForTest(g, observed); err != nil {
		t.Fatal(err)
	}
	g.Close()
	fresh, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	v, err := decodeAutoDomain(fresh.state.AutoDNS)
	if err != nil || v.header.LastObservedClock != observed.Format("2006-01-02T15:04:05.000000000Z") || v.header.Version != 2 || len(v.active) != 0 || len(v.known) != 0 || len(v.unknown) != 0 || !autoSameOuter(before, fresh.state) {
		t.Fatalf("cold high water or evidence differs: %+v %v", v.header, err)
	}
	expected, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := observeClockForTest(fresh, start); !errors.Is(err, autoddnsmodel.ErrClockRollback) {
		t.Fatalf("cold rollback not refused: %v", err)
	}
	if err := observeClockForTest(fresh, observed); err != nil {
		t.Fatalf("same sample must be harmless: %v", err)
	}
	current, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(expected, current) {
		t.Fatalf("rollback or equal-time tick altered persisted file: %v", err)
	}
}

func TestAutoDNSClockObservationLostAckBlocksSameProcess(t *testing.T) {
	for _, tc := range []struct {
		name  string
		saved bool
	}{{"save_not_applied", false}, {"save_applied_but_ack_lost", true}} {
		t.Run(tc.name, func(t *testing.T) {
			g, path := autoFormalGateway(t)
			if _, err := g.commitAutoReplacementLocked(autoFixtureDomain(t)); err != nil {
				t.Fatal(err)
			}
			start, err := autoddnsmodel.ParseUTC(autoFixtureClock)
			if err != nil {
				t.Fatal(err)
			}
			fault := &autoFailWriter{base: fileStateWriter{path}, after: tc.saved}
			g.writer = fault
			if err := observeClockForTest(g, start.Add(time.Nanosecond)); err == nil || err.Error() != "outcome_unknown" || !g.state.WriteBlocked {
				t.Fatalf("ACK uncertainty not blocked: %v", err)
			}
			if err := observeClockForTest(g, start.Add(time.Second)); err == nil || fault.calls != 1 {
				t.Fatalf("same process retried uncertain clock observation: %v saves=%d", err, fault.calls)
			}
			g.Close()
			fresh, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer fresh.Close()
			err = observeClockForTest(fresh, start)
			if tc.saved && !errors.Is(err, autoddnsmodel.ErrClockRollback) || !tc.saved && err != nil {
				t.Fatalf("cold open did not trust exactly the durable image: %v", err)
			}
		})
	}
}
