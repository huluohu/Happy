package core

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"happy.local/happy/internal/autoddnsmodel"
	"happy.local/happy/internal/publicipdiscovery"
)

type autoDNSBlockingRead struct {
	entered chan struct{}
	release chan struct{}
}

func (f *autoDNSBlockingRead) Read(ctx context.Context, family publicipdiscovery.Family) (publicipdiscovery.Observation, error) {
	close(f.entered)
	select {
	case <-f.release:
		return publicipdiscovery.Observation{Family: family, Address: "8.8.8.8"}, nil
	case <-ctx.Done():
		return publicipdiscovery.Observation{}, ctx.Err()
	}
}

func TestDDNSConsoleCancelExactQueuedBeforeObserver(t *testing.T) {
	g, p, driver := autoManualFixture(t)
	now, _ := autoddnsmodel.ParseUTC(autoFixtureClock)
	setSchedulerClock(g, now)
	var callback func()
	g.autoDNSConsoleTestTimer = func(_ time.Duration, run func()) *time.Timer {
		callback = run
		return time.AfterFunc(time.Hour, func() {})
	}
	reviewed, e := g.PrepareDDNSCheck(p, "cloud-home")
	if e != nil {
		t.Fatal(e)
	}
	started, e := g.EnableDDNSCheck(p, reviewed.ID, reviewed.ID)
	if e != nil || started.State != "scheduled_read_only" {
		t.Fatal(started, e)
	}
	if visible, e := g.DDNSReadOnlyStatus(p, "cloud-home"); e != nil || visible.ScheduleID != reviewed.ID {
		t.Fatal("missing exact scheduled identity", visible, e)
	}
	if _, e = g.CancelDDNSCheck(p, "cloud-home", strings.Repeat("0", 48), reviewed.DueUTC); e == nil {
		t.Fatal("wrong schedule cancelled")
	}
	if _, e = g.CancelDDNSCheck(p, "cloud-home", reviewed.ID, now.Format(autoDDNSUTCLayout)); e == nil {
		t.Fatal("wrong schedule instant cancelled")
	}
	other, e := g.AuthenticateIdentity("auto-owner", localSyntheticPassword, "other-cancel")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(other); e != nil {
		t.Fatal(e)
	}
	if visible, e := g.DDNSReadOnlyStatus(other, "cloud-home"); e != nil || visible.ScheduleID != "" {
		t.Fatal("other session got cancel identity", visible, e)
	}
	if _, e = g.CancelDDNSCheck(other, "cloud-home", reviewed.ID, reviewed.DueUTC); e == nil {
		t.Fatal("wrong issued session cancelled")
	}
	cancelled, e := g.CancelDDNSCheck(p, "cloud-home", reviewed.ID, reviewed.DueUTC)
	if e != nil || cancelled.State != "cancelled_before_read" {
		t.Fatal(cancelled, e)
	}
	if repeat, e := g.CancelDDNSCheck(p, "cloud-home", reviewed.ID, reviewed.DueUTC); e != nil || repeat != cancelled {
		t.Fatal("cancel receipt is not exact", repeat, e)
	}
	due, _ := autoddnsmodel.ParseUTC(reviewed.DueUTC)
	setSchedulerClock(g, due)
	callback() // Simulate an already awakened timer racing with cancellation.
	if status, e := g.DDNSReadOnlyStatus(p, "cloud-home"); e != nil || status.State != "cancelled_before_read" {
		t.Fatal(status, e)
	}
	if r, w := driver.counts(); r != 0 || w != 0 {
		t.Fatal("provider traffic from cancelled schedule", r, w)
	}
	path := g.path
	g.Close()
	cold, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer cold.Close()
	if cold.autoDNSConsoleTimer != nil {
		t.Fatal("queued check restored on restart")
	}
	d, e := decodeAutoDomain(cold.state.AutoDNS)
	if e != nil || len(d.known) != 0 || len(d.active) != 0 {
		t.Fatal("denied cancellation created a run", e)
	}
}

func TestDDNSConsoleCancelCannotClaimInFlightObservation(t *testing.T) {
	g, p, driver := autoManualFixture(t)
	now, _ := autoddnsmodel.ParseUTC(autoFixtureClock)
	setSchedulerClock(g, now)
	var callback func()
	g.autoDNSConsoleTestTimer = func(_ time.Duration, run func()) *time.Timer {
		callback = run
		return time.AfterFunc(time.Hour, func() {})
	}
	blocking := &autoDNSBlockingRead{make(chan struct{}), make(chan struct{})}
	g.autoDNSConsoleTestSource = blocking
	release := sync.OnceFunc(func() { close(blocking.release) })
	defer release()
	reviewed, e := g.PrepareDDNSCheck(p, "cloud-home")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.EnableDDNSCheck(p, reviewed.ID, reviewed.ID); e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	due, _ := autoddnsmodel.ParseUTC(reviewed.DueUTC)
	g.now = func() time.Time { return due }
	g.autoDNSConsoleTimer.timer.Stop() // Test controls exact wake manually.
	g.mu.Unlock()
	done := make(chan struct{})
	go func() { defer close(done); callback() }()
	select {
	case <-blocking.entered:
	case <-done:
		status, e := g.DDNSReadOnlyStatus(p, "cloud-home")
		t.Fatal("owned callback returned before dispatch", status, e)
	case <-time.After(30 * time.Second):
		t.Fatal("owned callback stalled before dispatch")
	}
	if status, e := g.DDNSReadOnlyStatus(p, "cloud-home"); e != nil || status.State != "reading_read_only" || status.ScheduleID != "" {
		t.Fatal(status, e)
	}
	if _, e = g.CancelDDNSCheck(p, "cloud-home", reviewed.ID, reviewed.DueUTC); e == nil || e.Error() != "auto_check_too_late" {
		t.Fatal("must report too late, never cancelled", e)
	}
	release()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("owned terminal read did not finish")
	}
	if r, w := driver.counts(); r != 1 || w != 0 {
		t.Fatal(r, w)
	}
}

func TestDDNSConsoleStaleTimerCannotTakeReplacementLease(t *testing.T) {
	g, p, driver := autoManualFixture(t)
	now, _ := autoddnsmodel.ParseUTC(autoFixtureClock)
	setSchedulerClock(g, now)
	callbacks := []func(){}
	g.autoDNSConsoleTestTimer = func(_ time.Duration, run func()) *time.Timer {
		callbacks = append(callbacks, run)
		return time.AfterFunc(time.Hour, func() {})
	}
	g.autoDNSConsoleTestSource = &autoDNSDiscoveryFixture{address: "8.8.8.8"}
	first, e := g.PrepareDDNSCheck(p, "cloud-home")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.EnableDDNSCheck(p, first.ID, first.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = g.CancelDDNSCheck(p, first.Service, first.ID, first.DueUTC); e != nil {
		t.Fatal(e)
	}
	second, e := g.PrepareDDNSCheck(p, "cloud-home")
	if e != nil {
		t.Fatal(e)
	}
	if first.ID == second.ID || first.DueUTC != second.DueUTC {
		t.Fatal("fixture expected same policy and time")
	}
	if _, e = g.EnableDDNSCheck(p, second.ID, second.ID); e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	due, _ := autoddnsmodel.ParseUTC(second.DueUTC)
	g.now = func() time.Time { return due }
	g.autoDNSConsoleTimer.timer.Stop()
	g.mu.Unlock()
	callbacks[0]()
	if r, w := driver.counts(); r != 0 || w != 0 {
		t.Fatal("stale callback took replacement lease", r, w)
	}
	if status, e := g.DDNSReadOnlyStatus(p, "cloud-home"); e != nil || status.ScheduleID != second.ID {
		t.Fatal(status, e)
	}
	callbacks[1]()
	if r, w := driver.counts(); r != 1 || w != 0 {
		t.Fatal("replacement own callback cannot run", r, w)
	}
}

// A changed reviewed provider configuration invalidates a queued observation.
// The next owner review must not wait for a stale timer callback to run.
func TestDDNSConsoleConfigChangeReleasesOnlyQueuedDispatch(t *testing.T) {
	g, p, probe := autoManualFixture(t)
	now, _ := autoddnsmodel.ParseUTC(autoFixtureClock)
	setSchedulerClock(g, now)
	var wake func()
	g.autoDNSConsoleTestTimer = func(_ time.Duration, run func()) *time.Timer {
		wake = run
		return time.AfterFunc(time.Hour, func() {})
	}
	g.autoDNSConsoleTestSource = &autoDNSDiscoveryFixture{address: "8.8.8.8"}
	old, e := g.PrepareDDNSCheck(p, "cloud-home")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.EnableDDNSCheck(p, old.ID, old.ID); e != nil {
		t.Fatal(e)
	}
	staleWake := wake
	c := cloudflareConfigSpec()
	c.CloudflareDNS.Content = "192.0.2.9"
	plan, e := g.Preview(p, c)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "review-stale-queued"); e != nil {
		t.Fatal(e)
	}
	next, e := g.PrepareDDNSCheck(p, "cloud-home")
	if e != nil || next.ID == old.ID {
		t.Fatal("stale queued check holds new owner review", next, e)
	}
	if _, e = g.EnableDDNSCheck(p, old.ID, old.ID); e == nil {
		t.Fatal("old owner review restarted")
	}
	if _, e = g.EnableDDNSCheck(p, next.ID, next.ID); e != nil {
		t.Fatal("fresh exact review cannot arm", e)
	}
	nextDue, e := autoddnsmodel.ParseUTC(next.DueUTC)
	if e != nil {
		t.Fatal(e)
	}
	setSchedulerClock(g, nextDue)
	staleWake() // Already awakened old goroutine must not win or clear the replacement.
	if r, w := probe.counts(); r != 0 || w != 0 {
		t.Fatal("stale observer contacted provider", r, w)
	}
	if visible, e := g.DDNSReadOnlyStatus(p, "cloud-home"); e != nil || visible.ScheduleID != next.ID {
		t.Fatal("stale callback changed replacement", visible, e)
	}
	wake()
	if r, w := probe.counts(); r != 1 || w != 0 {
		t.Fatal("fresh observer did not perform exactly one owned GET", r, w)
	}
}
