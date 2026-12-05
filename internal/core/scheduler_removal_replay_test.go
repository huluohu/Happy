package core

import (
	"context"
	"testing"
)

func TestScheduleRemovalWaitsForRealCancelledWorker(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	spec.Enabled = true
	approveSchedule(t, g, p, spec)
	started, release := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	g.mu.Lock()
	g.scheduler.runner = func(ctx context.Context, _ string) (*ScheduleResult, error) {
		close(started)
		<-ctx.Done()
		<-release
		return nil, ctx.Err()
	}
	g.mu.Unlock()
	state, _ := g.ReadSchedules(p)
	due := *state.Items[0].NextAt
	setSchedulerClock(g, due)
	g.scheduleTick(due, false)
	<-started
	spec.Enabled = false
	approveSchedule(t, g, p, spec)
	state, _ = g.ReadSchedules(p)
	req := ScheduleRemovalRequest{Version: state.Version, Name: spec.Name, Revision: state.Items[0].Revision}
	if _, e := g.PreviewScheduleRemoval(p, req); e == nil || e.Error() != "schedule_not_removable" {
		t.Fatal("unfinished worker removed", e)
	}
	close(release)
	awaitScheduleRun(t, g, p, "cancelled")
	r := removalReview(t, g, p, spec.Name)
	if _, e := g.ExecuteScheduleRemoval(p, r.ID, "settled-worker"); e != nil {
		t.Fatal(e)
	}
}
func TestScheduleRemovalOldApprovalAndEvictedReceiptCannotRecreate(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	approveSchedule(t, g, p, spec)
	state, _ := g.ReadSchedules(p)
	oldSave, e := g.PreviewSchedule(p, state.Version, spec)
	if e != nil {
		t.Fatal(e)
	}
	removed := removalReview(t, g, p, spec.Name)
	if _, e := g.ExecuteScheduleRemoval(p, removed.ID, "old-removal"); e != nil {
		t.Fatal(e)
	}
	if _, e := g.ExecuteSchedule(p, oldSave.ID, "unused-old-save"); e == nil {
		t.Fatal("old save resurrected removed item")
	}
	approveSchedule(t, g, p, spec)
	state, _ = g.ReadSchedules(p)
	id := state.Items[0].InstanceID
	for i := 0; i < 65; i++ {
		approveSchedule(t, g, p, spec)
	}
	if _, e := g.ScheduleRemovalReceipt(p, removed.ID, "old-removal"); e == nil {
		t.Fatal("receipt not evicted")
	}
	if _, e := g.ExecuteScheduleRemoval(p, removed.ID, "old-removal"); e == nil {
		t.Fatal("evicted receipt authorized deletion")
	}
	state, _ = g.ReadSchedules(p)
	if len(state.Items) != 1 || state.Items[0].InstanceID != id {
		t.Fatal("new incarnation changed")
	}
}
