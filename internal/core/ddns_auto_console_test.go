package core

import (
	"testing"
	"time"

	"happy.local/happy/internal/autoddnsmodel"
)

func TestDDNSConsoleOperatorEnableStatusOwnedNoWrite(t *testing.T) {
	g, p, owned := autoManualFixture(t)
	now, e := autoddnsmodel.ParseUTC(autoFixtureClock)
	if e != nil {
		t.Fatal(e)
	}
	setSchedulerClock(g, now)
	if initial, e := g.DDNSReadOnlyStatus(p, "cloud-home"); e != nil || initial.State != "idle" {
		t.Fatal(initial, e)
	}
	reviewed, e := g.PrepareDDNSCheck(p, "cloud-home")
	if e != nil || reviewed.Name != "home.example" || reviewed.Type != "A" || reviewed.Service != "cloud-home" {
		t.Fatal(reviewed, e)
	}
	if reads, writes := owned.counts(); reads != 0 || writes != 0 {
		t.Fatal("preview contacted provider")
	}
	if _, e = g.EnableDDNSCheck(p, reviewed.ID, "mismatch"); e == nil {
		t.Fatal("review not required")
	}
	// Retain the native timer and production callback. Advance the fixture's
	// business clock at wake, so runner speed cannot spend the due window.
	due := now.Add(2 * time.Second)
	done := make(chan struct{})
	var scheduledDelay time.Duration
	g.mu.Lock()
	g.autoDNSConsoleReview.due = due
	g.autoDNSConsoleReview.public.DueUTC = due.Format(autoDDNSUTCLayout)
	g.autoDNSConsoleTestSource = &autoDNSDiscoveryFixture{address: "8.8.8.8"}
	g.autoDNSConsoleTestTimer = func(delay time.Duration, run func()) *time.Timer {
		scheduledDelay = delay
		return time.AfterFunc(delay, func() {
			defer close(done)
			setSchedulerClock(g, due)
			run()
		})
	}
	g.mu.Unlock()
	owned.current = "1.1.1.1"
	enabled, e := g.EnableDDNSCheck(p, reviewed.ID, reviewed.ID)
	if e != nil || enabled.State != "scheduled_read_only" {
		t.Fatal(enabled, e)
	}
	if _, e = g.EnableDDNSCheck(p, reviewed.ID, reviewed.ID); e == nil {
		t.Fatal("review replay")
	}
	if scheduledDelay != due.Sub(now) {
		t.Fatal("wrong delay for the exact owner review", scheduledDelay)
	}
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("owned native timer callback stalled")
	}
	last, e := g.DDNSReadOnlyStatus(p, "cloud-home")
	if e != nil || last.State != "manual_review_required" {
		t.Fatal("owned callback did not settle", last, e)
	}
	completed, e := autoddnsmodel.ParseUTC(last.CompletedUTC)
	if e != nil || completed.Before(due) || last.RecordContent != "1.1.1.1" || last.Address != "8.8.8.8" {
		t.Fatal("missing exact historical read evidence", last, e)
	}
	if reads, writes := owned.counts(); reads != 1 || writes != 0 {
		t.Fatal(reads, writes)
	}
	if _, e = g.PrepareDDNSCheck(Principal{}, "cloud-home"); e == nil {
		t.Fatal("anonymous prepare worked")
	}
	back := g.path
	g.Close()
	cold, e := Open(back)
	if e != nil {
		t.Fatal(e)
	}
	defer cold.Close()
	if cold.autoDNSConsoleTimer != nil {
		t.Fatal("reopened timer")
	}
	q, e := cold.AuthenticateIdentity("auto-owner", localSyntheticPassword, "auto-history-cold")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = cold.IssueManagementSession(q); e != nil {
		t.Fatal(e)
	}
	if got, e := cold.DDNSReadOnlyStatus(q, "cloud-home"); e != nil || got != last {
		t.Fatal("cold status lost historical check", got, last, e)
	}
	if got, e := cold.DDNSReadOnlyStatus(p, "cloud-home"); e == nil {
		t.Fatal("old authority read the cold status", got)
	}
	if reads, writes := owned.counts(); reads != 1 || writes != 0 {
		t.Fatal("cold status called provider", reads, writes)
	}
}

// A configuration change before exact confirmation cannot start even a
// read-only timer, and an ambiguous install must not send discovery or GET.
func TestDDNSConsoleOperatorStaleOrLostEnable(t *testing.T) {
	for _, mode := range []string{"stale", "lost"} {
		t.Run(mode, func(t *testing.T) {
			g, p, owned := autoManualFixture(t)
			now, _ := autoddnsmodel.ParseUTC(autoFixtureClock)
			setSchedulerClock(g, now)
			reviewed, e := g.PrepareDDNSCheck(p, "cloud-home")
			if e != nil {
				t.Fatal(e)
			}
			if mode == "stale" {
				g.mu.Lock()
				g.state.Version++
				g.mu.Unlock()
			} else {
				g.writer = &autoFailWriter{base: fileStateWriter{g.path}, after: true}
			}
			if _, e = g.EnableDDNSCheck(p, reviewed.ID, reviewed.ID); e == nil {
				t.Fatal("unsafe enable")
			}
			if g.autoDNSConsoleTimer != nil {
				t.Fatal("timer allocated after denied enable")
			}
			if r, w := owned.counts(); r != 0 || w != 0 {
				t.Fatal(r, w)
			}
		})
	}
}
