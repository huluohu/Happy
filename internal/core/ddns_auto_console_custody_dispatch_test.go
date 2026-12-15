package core

import (
	"testing"
	"time"

	"happy.local/happy/internal/autoddnsmodel"
)

func TestDDNSConsoleCredentialClosureBeforeWakeDoesNotReserve(t *testing.T) {
	g, p, provider := autoManualFixture(t)
	now, _ := autoddnsmodel.ParseUTC(autoFixtureClock)
	setSchedulerClock(g, now)
	var wake func()
	g.autoDNSConsoleTestTimer = func(_ time.Duration, callback func()) *time.Timer {
		wake = callback
		return time.AfterFunc(time.Hour, func() {})
	}
	g.autoDNSConsoleTestSource = &autoDNSDiscoveryFixture{address: "8.8.8.8"}
	review, e := g.PrepareDDNSCheck(p, "cloud-home")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.EnableDDNSCheck(p, review.ID, review.ID); e != nil {
		t.Fatal(e)
	}
	if status, e := g.DDNSReadOnlyStatus(p, "cloud-home"); e != nil || status.ScheduleID != review.ID {
		t.Fatal("valid scheduled check was not shown", status, e)
	}
	prior := g.state.AutoDNS
	check := g.autoDNSConsoleTimer
	check.timer.Stop() // Manually drive the real callback at its controlled due.
	g.cloudflareDNS.credentials.Close()
	if status, e := g.DDNSReadOnlyStatus(p, "cloud-home"); e != nil || status.State != "interrupted" || status.ScheduleID != "" {
		t.Error("closed custody still appeared runnable", status, e)
	}
	now, e = autoddnsmodel.ParseUTC(review.DueUTC)
	if e != nil {
		t.Fatal(e)
	}
	setSchedulerClock(g, now)
	wake()
	wake() // A stale callback retry cannot manufacture a lease or evidence.
	v, e := decodeAutoDomain(g.state.AutoDNS)
	if e != nil {
		t.Fatal(e)
	}
	if g.state.AutoDNS != prior || len(v.active) != 0 || len(v.known) != 0 || v.policies[check.policySlot].Counters.RunsTotal != 0 {
		t.Error("lost custody spent a durable observation slot or created a fence")
	}
	g.mu.Lock()
	fenced := g.cloudflareDNSUnresolvedLocked(check.review.target.ZoneID, check.review.target.RecordID)
	g.mu.Unlock()
	if fenced {
		t.Error("a check that never started fenced the manual target")
	}
	if status, e := g.DDNSReadOnlyStatus(p, "cloud-home"); e != nil || status.State != "interrupted" || status.ScheduleID != "" {
		t.Error("refused callback lost the interrupted state", status, e)
	}
	if r, w := provider.counts(); r != 0 || w != 0 {
		t.Fatal("closed custody touched provider", r, w)
	}
}

func TestDDNSConsoleCredentialClosureLateStillRecordsClock(t *testing.T) {
	g, p, provider := autoManualFixture(t)
	now, _ := autoddnsmodel.ParseUTC(autoFixtureClock)
	setSchedulerClock(g, now)
	var wake func()
	g.autoDNSConsoleTestTimer = func(_ time.Duration, callback func()) *time.Timer {
		wake = callback
		return time.AfterFunc(time.Hour, func() {})
	}
	g.autoDNSConsoleTestSource = &autoDNSDiscoveryFixture{address: "8.8.8.8"}
	review, e := g.PrepareDDNSCheck(p, "cloud-home")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.EnableDDNSCheck(p, review.ID, review.ID); e != nil {
		t.Fatal(e)
	}
	check := g.autoDNSConsoleTimer
	check.timer.Stop()
	g.cloudflareDNS.credentials.Close()
	now, e = autoddnsmodel.ParseUTC(review.DueUTC)
	if e != nil {
		t.Fatal(e)
	}
	now = now.Add(autoDDNSFirstWindow)
	setSchedulerClock(g, now)
	if status, e := g.DDNSReadOnlyStatus(p, "cloud-home"); e != nil || status.State != "expired_before_read" || status.ScheduleID != "" {
		t.Fatal("late, closed work did not give the closed window precedence", status, e)
	}
	wake()
	wake()
	v, e := decodeAutoDomain(g.state.AutoDNS)
	if e != nil {
		t.Fatal(e)
	}
	if v.header.LastObservedClock != now.Format(autoDDNSUTCLayout) {
		t.Error("late callback no longer persists the observed clock", v.header.LastObservedClock)
	}
	if len(v.active) != 0 || len(v.known) != 0 || v.policies[check.policySlot].Counters.RunsTotal != 0 {
		t.Error("closed late check reserved a run or produced fabricated evidence")
	}
	g.mu.Lock()
	fenced := g.cloudflareDNSUnresolvedLocked(check.review.target.ZoneID, check.review.target.RecordID)
	g.mu.Unlock()
	if fenced {
		t.Error("late closed work fenced the manual target")
	}
	if r, w := provider.counts(); r != 0 || w != 0 {
		t.Fatal("late closed custody touched provider", r, w)
	}
}
