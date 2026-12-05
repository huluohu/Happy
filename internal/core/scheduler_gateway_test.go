package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

func schedulerFixture(t *testing.T) (*Gateway, Principal) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("native scheduler filesystem custody not qualified")
	}
	g, p := profileGateway(t)
	spec := Spec{Name: "alpha", Listen: "127.0.0.1:18881", Target: "127.0.0.1:19881", Enabled: false}
	plan, e := g.Preview(p, spec)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, NewID()); e != nil {
		t.Fatal(e)
	}
	return g, p
}
func schedulerSpec() ScheduleSpec {
	return ScheduleSpec{Name: "observe", Type: "service_status", Service: "alpha", Timing: ScheduleTiming{Mode: "interval", Zone: "UTC", EverySeconds: 10}, Until: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
}
func approveSchedule(t *testing.T, g *Gateway, p Principal, spec ScheduleSpec) ScheduleReceipt {
	t.Helper()
	state, e := g.ReadSchedules(p)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.PreviewSchedule(p, state.Version, spec)
	if e != nil {
		t.Fatal(e)
	}
	r, e := g.ExecuteSchedule(p, plan.ID, "schedule-"+plan.ID)
	if e != nil || r.Status != "succeeded" {
		t.Fatal(r, e)
	}
	return r
}
func setSchedulerClock(g *Gateway, now time.Time) {
	g.mu.Lock()
	g.now = func() time.Time { return now }
	g.mu.Unlock()
}
func awaitScheduleRun(t *testing.T, g *Gateway, p Principal, status string) ScheduleRun {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		state, e := g.ReadSchedules(p)
		if e != nil {
			t.Fatal(e)
		}
		for i := len(state.Runs) - 1; i >= 0; i-- {
			if state.Runs[i].Status == status {
				return state.Runs[i]
			}
		}
		time.Sleep(time.Millisecond)
	}
	state, _ := g.ReadSchedules(p)
	t.Fatal("missing run", status, state)
	return ScheduleRun{}
}
func TestSchedulerActualReadDefaultOffApprovalAndDisable(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	approveSchedule(t, g, p, spec)
	state, e := g.ReadSchedules(p)
	if e != nil || len(state.Items) != 1 || state.Items[0].NextAt != nil || len(state.Runs) != 0 {
		t.Fatal(state, e)
	}
	spec.Enabled = true
	approveSchedule(t, g, p, spec)
	state, _ = g.ReadSchedules(p)
	due := *state.Items[0].NextAt
	setSchedulerClock(g, due)
	g.scheduleTick(due, false)
	run := awaitScheduleRun(t, g, p, "succeeded")
	if run.Result == nil || run.Result.Runtime != "stopped" || run.Result.ConfigVersion != g.state.Version {
		t.Fatal("not actual runtime snapshot", run)
	}
	spec.Enabled = false
	approveSchedule(t, g, p, spec)
	g.scheduleTick(due.Add(time.Hour), false)
	state, _ = g.ReadSchedules(p)
	if len(state.Runs) != 1 || state.Items[0].Condition != "disabled" {
		t.Fatal(state)
	}
	raw, _ := json.Marshal(state)
	if strings.Contains(string(raw), p.Actor) || strings.Contains(string(raw), p.Session) || strings.Contains(string(raw), "AuthVersion") {
		t.Fatal("private grant projected")
	}
}
func TestSchedulerBindingExpiryIdempotencyAndUnknown(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	plan, e := g.PreviewSchedule(p, 0, spec)
	if e != nil {
		t.Fatal(e)
	}
	other, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "second-scheduler-session")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteSchedule(other, plan.ID, "key"); e == nil {
		t.Fatal("approval transferred")
	}
	if e = g.CancelSchedule(p, plan.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteSchedule(p, plan.ID, "key"); e == nil {
		t.Fatal("cancelled executed")
	}
	plan, e = g.PreviewSchedule(p, 0, spec)
	if e != nil {
		t.Fatal(e)
	}
	writer := g.scheduler.store.write
	g.scheduler.store.write = func(b []byte) error {
		if e := writer(b); e != nil {
			return e
		}
		return errors.New("synthetic postrename uncertainty")
	}
	r, e := g.ExecuteSchedule(p, plan.ID, "unknown-key")
	if e != nil || r.Status != "unknown" {
		t.Fatal(r, e)
	}
	if _, e = g.ExecuteSchedule(p, plan.ID, "other-key"); e == nil {
		t.Fatal("unknown replayed")
	}
	state, _ := g.ReadSchedules(p)
	if state.Status != "blocked" {
		t.Fatal(state)
	}
}
func TestSchedulerOverlapCancellationAndMissedNoReplay(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	spec.Enabled = true
	approveSchedule(t, g, p, spec)
	started := make(chan struct{})
	g.mu.Lock()
	g.scheduler.runner = func(ctx context.Context, _ string) (*ScheduleResult, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	g.mu.Unlock()
	state, _ := g.ReadSchedules(p)
	due := *state.Items[0].NextAt
	setSchedulerClock(g, due)
	g.scheduleTick(due, false)
	<-started
	later := due.Add(10 * time.Second)
	setSchedulerClock(g, later)
	g.scheduleTick(later, false)
	awaitScheduleRun(t, g, p, "skipped")
	spec.Enabled = false
	approveSchedule(t, g, p, spec)
	awaitScheduleRun(t, g, p, "cancelled")
	spec.Enabled = true
	approveSchedule(t, g, p, spec)
	state, _ = g.ReadSchedules(p)
	next := state.Items[0].NextAt.Add(time.Minute)
	setSchedulerClock(g, next)
	g.scheduleTick(next, false)
	r := awaitScheduleRun(t, g, p, "skipped")
	if r.Code != "missed" {
		t.Fatal(r)
	}
}
func TestSchedulerRechecksGrantAtActualSnapshotRead(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	spec.Enabled = true
	approveSchedule(t, g, p, spec)
	g.mu.Lock()
	item := g.scheduler.store.data.Items[spec.Name]
	g.state.Identity = nil
	g.mu.Unlock()
	if _, e := g.scheduleRead(context.Background(), item); e == nil {
		t.Fatal("revoked grant still permits actual snapshot read")
	}
}
func TestSchedulerRestartMarksInterruptedAndNeverRestoresApproval(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	spec.Enabled = true
	approveSchedule(t, g, p, spec)
	pending, e := g.PreviewSchedule(p, 1, spec)
	if e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	next := cloneSchedules(g.scheduler.store.data)
	now := g.now().UTC()
	next.Runs = append(next.Runs, ScheduleRun{ID: NewID(), Name: spec.Name, Service: spec.Service, DueAt: now, StartedAt: &now, Status: "running"})
	item := next.Items[spec.Name]
	item.Condition = "running"
	next.Items[spec.Name] = item
	e = g.scheduler.store.save(next)
	g.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "fresh-scheduler-session")
	if e != nil {
		t.Fatal(e)
	}
	state, e := reopened.ReadSchedules(fresh)
	if e != nil || len(state.Runs) != 1 || state.Runs[0].Status != "unknown" || state.Runs[0].Code != "interrupted" {
		t.Fatal(state, e)
	}
	if _, e = reopened.ExecuteSchedule(fresh, pending.ID, "old-approval"); e == nil {
		t.Fatal("approval restored")
	}
	if _, e = reopened.ReadSchedules(p); e == nil {
		t.Fatal("old session authority restored")
	}
	if state.Items[0].NextAt == nil {
		t.Fatal("future schedule lost")
	}
	due := *state.Items[0].NextAt
	setSchedulerClock(reopened, due)
	reopened.scheduleTick(due, false)
	awaitScheduleRun(t, reopened, fresh, "succeeded")
}
func TestSchedulerAmbiguousReceiptReopensReadOnlyWithoutReplay(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	plan, e := g.PreviewSchedule(p, 0, spec)
	if e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	writer := g.scheduler.store.write
	g.scheduler.store.write = func(b []byte) error {
		if e := writer(b); e != nil {
			return e
		}
		return errors.New("synthetic postrename uncertainty")
	}
	g.mu.Unlock()
	r, e := g.ExecuteSchedule(p, plan.ID, "ambiguous-key")
	if e != nil || r.Status != "unknown" {
		t.Fatal(r, e)
	}
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "new-receipt-session")
	if e != nil {
		t.Fatal(e)
	}
	verified, e := reopened.ScheduleReceipt(fresh, plan.ID, "ambiguous-key")
	if e != nil || verified.Status != "succeeded" || verified.ID != r.ID {
		t.Fatal(verified, e)
	}
	if _, e = reopened.ExecuteSchedule(fresh, plan.ID, "different-key"); e == nil {
		t.Fatal("unknown approval replayed")
	}
}
func TestSchedulerGlobalQuotaAndConcurrentCloseJoin(t *testing.T) {
	g, p := schedulerFixture(t)
	now := time.Now().UTC()
	setSchedulerClock(g, now)
	g.mu.Lock()
	started := make(chan struct{}, 4)
	g.scheduler.runner = func(ctx context.Context, _ string) (*ScheduleResult, error) {
		started <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	g.mu.Unlock()
	for i := 0; i < 6; i++ {
		spec := schedulerSpec()
		spec.Name = fmt.Sprintf("task%d", i)
		spec.Enabled = true
		approveSchedule(t, g, p, spec)
	}
	due := now.Add(10 * time.Second)
	setSchedulerClock(g, due)
	g.scheduleTick(due, false)
	for i := 0; i < 4; i++ {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("worker did not start")
		}
	}
	g.mu.Lock()
	if len(g.scheduler.active) != 4 {
		t.Fatal(len(g.scheduler.active))
	}
	skips := 0
	for _, r := range g.scheduler.store.data.Runs {
		if r.Code == "capacity" {
			skips++
		}
	}
	g.mu.Unlock()
	if skips != 2 {
		t.Fatal(skips)
	}
	done := make(chan struct{}, 2)
	for i := 0; i < 2; i++ {
		go func() { g.Close(); done <- struct{}{} }()
	}
	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("close did not join")
		}
	}
}
func TestSchedulerRealIdentityRevocationAndExpiryCannotResume(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("native scheduler custody not qualified")
	}
	g, p, second := accessGateway(t)
	spec := Spec{Name: "alpha", Listen: "127.0.0.1:18881", Target: "127.0.0.1:19881", Enabled: false}
	plan, e := g.Preview(p, spec)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "seed-alpha"); e != nil {
		t.Fatal(e)
	}
	task := schedulerSpec()
	task.Enabled = true
	approveSchedule(t, g, p, task)
	administrator, e := g.AuthenticateIdentity(second.Username, "synthetic persistent identity fixture", "scheduler-second-owner")
	if e != nil {
		t.Fatal(e)
	}
	change, e := g.PreviewAccountChange(administrator, AccountDraft{Operation: "access", TargetID: p.Actor, Role: "viewer"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(administrator, change.ID, "revoke-scheduler-owner"); e != nil {
		t.Fatal(e)
	}
	state, _ := g.ReadSchedules(administrator)
	due := *state.Items[0].NextAt
	setSchedulerClock(g, due)
	g.scheduleTick(due, false)
	r := awaitScheduleRun(t, g, administrator, "blocked")
	if r.Code != "authorization_revoked" || r.Result != nil {
		t.Fatal(r)
	}
	state, _ = g.ReadSchedules(administrator)
	if state.Items[0].NextAt != nil {
		t.Fatal("revoked grant left scheduled")
	}
	task.Until = due.Add(30 * time.Second).Format(time.RFC3339)
	approveSchedule(t, g, administrator, task)
	setSchedulerClock(g, due.Add(time.Minute))
	g.scheduleTick(due.Add(time.Minute), false)
	r = awaitScheduleRun(t, g, administrator, "blocked")
	if r.Code != "grant_expired" {
		t.Fatal(r)
	}
	task.Enabled = false
	approveSchedule(t, g, administrator, task)
}
func TestSchedulerBackwardsClockCannotRepeatClaim(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	spec.Enabled = true
	approveSchedule(t, g, p, spec)
	state, _ := g.ReadSchedules(p)
	due := *state.Items[0].NextAt
	setSchedulerClock(g, due)
	g.scheduleTick(due, false)
	awaitScheduleRun(t, g, p, "succeeded")
	setSchedulerClock(g, due.Add(-time.Hour))
	g.scheduleTick(due.Add(-time.Hour), false)
	setSchedulerClock(g, due)
	g.scheduleTick(due, false)
	state, _ = g.ReadSchedules(p)
	if len(state.Runs) != 1 {
		t.Fatal("claim replayed after backwards clock", state.Runs)
	}
}
func TestSchedulerTickerSamplesCurrentClockUnderLock(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	spec.Enabled = true
	approveSchedule(t, g, p, spec)
	state, _ := g.ReadSchedules(p)
	due := *state.Items[0].NextAt
	now := due.Add(time.Minute)
	setSchedulerClock(g, now)
	g.scheduleTick(time.Time{}, false)
	state, _ = g.ReadSchedules(p)
	if len(state.Runs) != 1 || state.Runs[0].Code != "missed" {
		t.Fatal("ticker used stale/pre-lock clock", state)
	}
}

func TestSchedulerActualFiveSecondTimeoutCancelsAndRecords(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	spec.Enabled = true
	approveSchedule(t, g, p, spec)
	g.mu.Lock()
	g.scheduler.runner = func(ctx context.Context, _ string) (*ScheduleResult, error) { <-ctx.Done(); return nil, ctx.Err() }
	g.mu.Unlock()
	state, _ := g.ReadSchedules(p)
	due := *state.Items[0].NextAt
	setSchedulerClock(g, due)
	g.scheduleTick(due, false)
	deadline := time.Now().Add(7 * time.Second)
	for time.Now().Before(deadline) {
		state, e := g.ReadSchedules(p)
		if e != nil {
			t.Fatal(e)
		}
		for _, r := range state.Runs {
			if r.Status == "cancelled" && r.Code == "timeout" && r.Result == nil {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("fixed runtime timeout did not produce cancelled timeout record")
}
func TestSchedulerStartupSkipsEvenRecentMissedOccurrence(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	spec.Enabled = true
	approveSchedule(t, g, p, spec)
	path := g.path
	g.Close()
	filename := path + ".schedules.json"
	raw, e := os.ReadFile(filename)
	if e != nil {
		t.Fatal(e)
	}
	var disk schedulerDisk
	if e = json.Unmarshal(raw, &disk); e != nil {
		t.Fatal(e)
	}
	item := disk.Items[spec.Name]
	missed := time.Now().UTC().Add(-time.Second)
	item.NextAt = &missed
	disk.Items[spec.Name] = item
	raw, _ = json.Marshal(disk)
	if e = os.WriteFile(filename, raw, 0600); e != nil {
		t.Fatal(e)
	}
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "startup-scheduler-session")
	if e != nil {
		t.Fatal(e)
	}
	state, e := reopened.ReadSchedules(fresh)
	if e != nil || len(state.Runs) != 1 || state.Runs[0].Status != "skipped" || state.Runs[0].Code != "missed" || state.Items[0].NextAt == nil || !state.Items[0].NextAt.After(time.Now().UTC()) {
		t.Fatal(state, e)
	}
}

func TestSchedulePreviewEstimatesStayBoundedAndOutOfStoredPlan(t *testing.T) {
	g, p := schedulerFixture(t)
	anchor := time.Date(2026, 11, 22, 1, 0, 0, 314, time.UTC)
	setSchedulerClock(g, anchor)
	state, err := g.ReadSchedules(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		end     time.Duration
		enabled bool
		count   int
	}{
		{"capped", time.Minute, true, 3},
		{"expiry_is_exclusive", 30 * time.Second, true, 2},
		{"disabled_omits", time.Minute, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := schedulerSpec()
			spec.Enabled = tc.enabled
			spec.Until = anchor.Add(tc.end).Format(time.RFC3339Nano)
			plan, err := g.PreviewSchedule(p, state.Version, spec)
			if err != nil {
				t.Fatal(err)
			}
			decode := func(p SchedulePlan) []time.Time {
				t.Helper()
				buf, err := json.Marshal(p)
				if err != nil {
					t.Fatal(err)
				}
				var projected struct {
					EstimatedRuns []time.Time `json:"estimatedRuns"`
				}
				if err := json.Unmarshal(buf, &projected); err != nil {
					t.Fatal(err)
				}
				return projected.EstimatedRuns
			}
			rows := decode(plan)
			if len(rows) != tc.count {
				t.Fatalf("estimated runs = %d, want %d", len(rows), tc.count)
			}
			for i, got := range rows {
				if want := anchor.Add(time.Duration(i+1) * 10 * time.Second); !got.Equal(want) {
					t.Fatalf("estimate %d = %v, want %v", i, got, want)
				}
			}
			if tc.enabled && (plan.NextAt == nil || !plan.NextAt.Equal(rows[0])) {
				t.Fatal("estimate did not preserve nextAt")
			}
			g.mu.Lock()
			saved := g.scheduler.plans[plan.ID]
			g.mu.Unlock()
			if len(decode(saved)) != 0 {
				t.Fatal("advisory metadata entered stored approval")
			}
		})
	}
	after, err := g.ReadSchedules(p)
	if err != nil || len(after.Runs) != 0 || len(after.Items) != 0 || after.Version != state.Version {
		t.Fatal("preview changed durable schedule state", after, err)
	}
}
