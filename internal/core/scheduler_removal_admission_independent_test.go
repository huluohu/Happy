package core

import (
	"testing"
	"time"
)

func TestIndependentRemovalMixedExpiryAndSessionBinding(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	approveSchedule(t, g, p, spec)
	now := g.now()
	setSchedulerClock(g, now)
	state, _ := g.ReadSchedules(p)
	for i := 0; i < 32; i++ {
		if _, e := g.PreviewSchedule(p, state.Version, spec); e != nil {
			t.Fatal(e)
		}
		removalReview(t, g, p, spec.Name)
	}
	now = now.Add(2 * time.Minute)
	setSchedulerClock(g, now)
	review := removalReview(t, g, p, spec.Name)
	if len(g.scheduler.plans) != 0 || len(g.scheduler.removalPlans) != 1 {
		t.Fatal("removal did not prune both expired registries")
	}
	fresh, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "independent-new-session")
	if e != nil {
		t.Fatal(e)
	}
	if e = g.CancelScheduleRemoval(fresh, review.ID); e == nil || e.Error() != "approval_binding" {
		t.Fatal("foreign session cancelled review", e)
	}
	if _, e = g.ExecuteScheduleRemoval(fresh, review.ID, "wrong-session"); e == nil || e.Error() != "approval_binding" {
		t.Fatal("foreign session executed review", e)
	}
	if e = g.CancelScheduleRemoval(p, review.ID); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 32; i++ {
		if _, e = g.PreviewSchedule(p, state.Version, spec); e != nil {
			t.Fatal(e)
		}
		removalReview(t, g, p, spec.Name)
	}
	now = now.Add(2 * time.Minute)
	setSchedulerClock(g, now)
	if _, e = g.PreviewSchedule(p, state.Version, spec); e != nil {
		t.Fatal(e)
	}
	if len(g.scheduler.plans) != 1 || len(g.scheduler.removalPlans) != 0 {
		t.Fatal("save did not prune both expired registries")
	}
}

func TestIndependentRemovalLastVersionAndReceipt(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	approveSchedule(t, g, p, spec)
	const ceiling uint64 = 1 << 60
	g.scheduler.store.data.Version = ceiling - 1
	review := removalReview(t, g, p, spec.Name)
	writes := 0
	original := g.scheduler.store.write
	g.scheduler.store.write = func(raw []byte) error { writes++; return original(raw) }
	r, e := g.ExecuteScheduleRemoval(p, review.ID, "last-legal-removal")
	if e != nil || r.Status != "succeeded" || r.Version != ceiling || writes != 1 {
		t.Fatal(r, e, writes)
	}
	reopened := openSchedulerStore(g.scheduler.store.file.path)
	defer reopened.close()
	if reopened.blocked || reopened.data.Version != ceiling || reopened.data.Schema != 3 || len(reopened.data.Items) != 0 {
		t.Fatal("final removal unreadable")
	}
	got, e := g.ExecuteScheduleRemoval(p, review.ID, "last-legal-removal")
	if e != nil || got.ID != r.ID || writes != 1 {
		t.Fatal("historical replay at max", got, e, writes)
	}
	plan, e := g.PreviewSchedule(p, ceiling, spec)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteSchedule(p, plan.ID, "no-resurrection-at-max"); e == nil || e.Error() != "schedule_capacity" || writes != 1 {
		t.Fatal("max recreation", e, writes)
	}
}
