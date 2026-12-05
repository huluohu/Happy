package core

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestCronRealBackgroundTickReceiptAndDuplicate(t *testing.T) {
	g, p := schedulerFixture(t)
	now := time.Now().UTC().Truncate(time.Minute).Add(10 * time.Second)
	setSchedulerClock(g, now)
	spec := schedulerSpec()
	spec.Enabled = true
	spec.Timing = ScheduleTiming{Mode: "cron", Zone: "UTC", Expression: "  *   * * * *  "}
	plan, err := g.PreviewSchedule(p, 0, spec)
	if err != nil {
		t.Fatal(err)
	}
	if plan.After.Timing.Expression != "* * * * *" {
		t.Fatal("not canonicalized before approval", plan.After)
	}
	key := "cron-background-" + plan.ID
	receipt, err := g.ExecuteSchedule(p, plan.ID, key)
	if err != nil || receipt.Status != "succeeded" {
		t.Fatal(receipt, err)
	}
	again, err := g.ExecuteSchedule(p, plan.ID, key)
	if err != nil || again != receipt {
		t.Fatal("idempotency", again, err)
	}
	state, err := g.ReadSchedules(p)
	if err != nil || len(state.Items) != 1 || state.Items[0].NextAt == nil {
		t.Fatal(state, err)
	}
	due := *state.Items[0].NextAt
	setSchedulerClock(g, due)
	// Do NOT manually tick or install a runner: the production 500ms loop must
	// dispatch the actual read-only service_status and finish it.
	run := awaitScheduleRun(t, g, p, "succeeded")
	if run.Result == nil || run.Result.Runtime != "stopped" || !run.DueAt.Equal(due) {
		t.Fatal("not actual service observation", run)
	}
	g.scheduleTick(due, false)
	state, err = g.ReadSchedules(p)
	if err != nil || len(state.Runs) != 1 || !state.Items[0].NextAt.After(due) {
		t.Fatal("duplicate dispatch", state, err)
	}
	got, err := g.ScheduleReceipt(p, plan.ID, key)
	if err != nil || got != receipt {
		t.Fatal(got, err)
	}
	g.mu.Lock()
	schema := g.scheduler.store.data.Schema
	g.mu.Unlock()
	if schema != 2 {
		t.Fatal(schema)
	}
}

func TestCronActualRestartMissedNoCatchup(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	spec.Enabled = true
	spec.Timing = ScheduleTiming{Mode: "cron", Zone: "UTC", Expression: "* * * * *"}
	approveSchedule(t, g, p, spec)
	path := g.path
	g.Close()
	raw, err := os.ReadFile(path + ".schedules.json")
	if err != nil {
		t.Fatal(err)
	}
	var d schedulerDisk
	if err = json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	item := d.Items[spec.Name]
	due := time.Now().UTC().Truncate(time.Minute).Add(-3 * time.Minute)
	item.NextAt = &due
	d.Items[spec.Name] = item
	raw, err = json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path+".schedules.json", raw, 0600); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	fresh, err := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "cron-reopen")
	if err != nil {
		t.Fatal(err)
	}
	state, err := reopened.ReadSchedules(fresh)
	if err != nil || len(state.Runs) != 1 || state.Runs[0].Status != "skipped" || state.Runs[0].Code != "missed" || !state.Runs[0].DueAt.Equal(due) || state.Items[0].NextAt == nil || !state.Items[0].NextAt.After(time.Now()) {
		t.Fatal(state, err)
	}
}
