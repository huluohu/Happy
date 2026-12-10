package core

import (
	"testing"
	"time"

	"happy.local/happy/internal/autoddnsmodel"
)

func TestDDNSConsoleExpiredBeforeDelayedTimerIsNotCancellable(t *testing.T) {
	g, p, driver := autoManualFixture(t)
	initial, _ := autoddnsmodel.ParseUTC(autoFixtureClock)
	g.now = func() time.Time { return initial }
	var callback func()
	g.autoDNSConsoleTestTimer = func(_ time.Duration, run func()) *time.Timer {
		callback = run
		return time.AfterFunc(time.Hour, func() {})
	}
	review, e := g.PrepareDDNSCheck(p, "cloud-home")
	if e != nil {
		t.Fatal(e)
	}
	scheduled, e := g.EnableDDNSCheck(p, review.ID, review.ID)
	if e != nil || scheduled.ScheduleID != review.ID {
		t.Fatal(scheduled, e)
	}
	due, _ := autoddnsmodel.ParseUTC(review.DueUTC)
	g.mu.Lock()
	g.now = func() time.Time { return due.Add(autoDDNSFirstWindow - time.Nanosecond) }
	g.mu.Unlock()
	before, e := g.DDNSReadOnlyStatus(p, review.Service)
	if e != nil || before.State != "scheduled_read_only" || before.ScheduleID != review.ID {
		t.Fatal(before, e)
	}
	g.mu.Lock()
	g.now = func() time.Time { return due.Add(autoDDNSFirstWindow) }
	// The timer itself never fires; use the callback at the exact end below.
	if !g.autoDNSConsoleTimer.timer.Stop() {
		t.Fatal("fixture timer was not still pending")
	}
	g.mu.Unlock()
	status, e := g.DDNSReadOnlyStatus(p, review.Service)
	if e != nil || status.State != "expired_before_read" || status.ScheduleID != "" {
		t.Fatal(status, e)
	}
	if _, e = g.CancelDDNSCheck(p, review.Service, review.ID, review.DueUTC); e == nil || e.Error() != "auto_check_expired" {
		t.Fatalf("stale queued cancel cannot return success at exclusive boundary: %v", e)
	}
	callback()
	if r, w := driver.counts(); r != 0 || w != 0 {
		t.Fatal("expired callback performed provider work", r, w)
	}
	status, e = g.DDNSReadOnlyStatus(p, review.Service)
	if e != nil || status.State == "scheduled_read_only" || status.ScheduleID != "" {
		t.Fatal(status, e)
	}
}
