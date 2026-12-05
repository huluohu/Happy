package core

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
)

func removalReview(t *testing.T, g *Gateway, p Principal, name string) ScheduleRemovalPlan {
	t.Helper()
	state, e := g.ReadSchedules(p)
	if e != nil {
		t.Fatal(e)
	}
	for _, i := range state.Items {
		if i.Spec.Name == name {
			r, e := g.PreviewScheduleRemoval(p, ScheduleRemovalRequest{Version: state.Version, Name: name, Revision: i.Revision, InstanceID: scheduleInstancePointer(i.InstanceID)})
			if e != nil {
				t.Fatal(e)
			}
			return r
		}
	}
	t.Fatal("missing item")
	return ScheduleRemovalPlan{}
}
func TestScheduleRemovalQuotaAndNoHistoryMutation(t *testing.T) {
	g, p := schedulerFixture(t)
	for i := 0; i < 32; i++ {
		spec := schedulerSpec()
		spec.Name = fmt.Sprintf("plan-%02d", i)
		approveSchedule(t, g, p, spec)
	}
	state, _ := g.ReadSchedules(p)
	spec := schedulerSpec()
	if _, e := g.PreviewSchedule(p, state.Version, spec); e == nil || e.Error() != "schedule_busy" {
		t.Fatal(e)
	}
	review := removalReview(t, g, p, "plan-00")
	before := cloneSchedules(g.scheduler.store.data)
	receipt, e := g.ExecuteScheduleRemoval(p, review.ID, "remove-slot")
	if e != nil || receipt.Status != "succeeded" {
		t.Fatal(receipt, e)
	}
	if !reflect.DeepEqual(before.Runs, g.scheduler.store.data.Runs) || len(g.scheduler.store.data.Receipts) != len(before.Receipts)+1 {
		t.Fatal("history changed")
	}
	approveSchedule(t, g, p, spec)
	if len(g.scheduler.store.data.Items) != 32 {
		t.Fatal("slot not reclaimed")
	}
}
func TestScheduleRemovalSharedReviewsAndKeySpace(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	approveSchedule(t, g, p, spec)
	state, _ := g.ReadSchedules(p)
	for i := 0; i < 32; i++ {
		if _, e := g.PreviewSchedule(p, state.Version, spec); e != nil {
			t.Fatal(e)
		}
		removalReview(t, g, p, spec.Name)
	}
	if _, e := g.PreviewSchedule(p, state.Version, spec); e == nil || e.Error() != "schedule_busy" {
		t.Fatal("save got extra quota", e)
	}
	if _, e := g.PreviewScheduleRemoval(p, ScheduleRemovalRequest{Version: state.Version, Name: spec.Name, Revision: state.Items[0].Revision}); e == nil || e.Error() != "schedule_busy" {
		t.Fatal("remove got extra quota", e)
	}
	g.mu.Lock()
	for id := range g.scheduler.plans {
		delete(g.scheduler.plans, id)
	}
	for id := range g.scheduler.removalPlans {
		delete(g.scheduler.removalPlans, id)
	}
	g.mu.Unlock()
	save, e := g.PreviewSchedule(p, state.Version, spec)
	if e != nil {
		t.Fatal(e)
	}
	r, e := g.ExecuteSchedule(p, save.ID, "shared-key")
	if e != nil {
		t.Fatal(e)
	}
	remove := removalReview(t, g, p, spec.Name)
	if _, e := g.ExecuteScheduleRemoval(p, remove.ID, "shared-key"); e == nil || e.Error() != "invalid_key" {
		t.Fatal("save key reused", e)
	}
	if _, e := g.ScheduleRemovalReceipt(p, r.PlanID, "shared-key"); e == nil {
		t.Fatal("save receipt cast to removal")
	}
	gone, e := g.ExecuteScheduleRemoval(p, remove.ID, "removal-key")
	if e != nil {
		t.Fatal(e)
	}
	if _, e := g.ScheduleReceipt(p, gone.PlanID, "removal-key"); e == nil || e.Error() != "invalid_key" {
		t.Fatal("remove receipt cast to save", e)
	}
}
func TestScheduleRemovalUnknownWriteReopen(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(fmt.Sprint(after), func(t *testing.T) {
			g, p := schedulerFixture(t)
			spec := schedulerSpec()
			approveSchedule(t, g, p, spec)
			review := removalReview(t, g, p, spec.Name)
			write := g.scheduler.store.write
			g.scheduler.store.write = func(b []byte) error {
				if after {
					if e := write(b); e != nil {
						return e
					}
				}
				return errors.New("owned write ACK loss")
			}
			r, e := g.ExecuteScheduleRemoval(p, review.ID, "unknown-remove")
			if e != nil || r.Status != "unknown" || !g.scheduler.store.blocked {
				t.Fatal(r, e)
			}
			if _, e := g.ExecuteScheduleRemoval(p, review.ID, "second-key"); e == nil {
				t.Fatal("unknown retried")
			}
			if _, e := g.ScheduleReceipt(p, review.ID, "unknown-remove"); e == nil {
				t.Fatal("unknown type collision")
			}
			if r2, e := g.ScheduleRemovalReceipt(p, review.ID, "unknown-remove"); e != nil || r2.Status != "unknown" {
				t.Fatal(r2, e)
			}
			path := g.path
			g.Close()
			opened, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			defer opened.Close()
			fresh, e := opened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "fresh-removal")
			if e != nil {
				t.Fatal(e)
			}
			state, e := opened.ReadSchedules(fresh)
			if e != nil {
				t.Fatal(e)
			}
			if after {
				if len(state.Items) != 0 {
					t.Fatal(state)
				}
				r, e := opened.ScheduleRemovalReceipt(fresh, review.ID, "unknown-remove")
				if e != nil || r.Status != "succeeded" {
					t.Fatal(r, e)
				}
			} else {
				if len(state.Items) != 1 {
					t.Fatal(state)
				}
				if _, e := opened.ScheduleRemovalReceipt(fresh, review.ID, "unknown-remove"); e == nil {
					t.Fatal("invented receipt")
				}
			}
			if _, e := opened.ExecuteScheduleRemoval(fresh, review.ID, "new-restart-key"); e == nil {
				t.Fatal("restored approval")
			}
		})
	}
}
func TestScheduleRemovalActiveAndRetainedUnknown(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	approveSchedule(t, g, p, spec)
	state, _ := g.ReadSchedules(p)
	req := ScheduleRemovalRequest{Version: state.Version, Name: spec.Name, Revision: state.Items[0].Revision}
	g.mu.Lock()
	g.scheduler.active[spec.Name] = scheduleActive{id: NewID(), cancel: func() {}}
	g.mu.Unlock()
	if _, e := g.PreviewScheduleRemoval(p, req); e == nil {
		t.Fatal("active removed")
	}
	g.mu.Lock()
	delete(g.scheduler.active, spec.Name)
	now := g.now()
	next := cloneSchedules(g.scheduler.store.data)
	next.Runs = append(next.Runs, ScheduleRun{ID: NewID(), Name: spec.Name, Service: spec.Service, DueAt: now, StartedAt: &now, FinishedAt: &now, Status: "unknown", Code: "interrupted"})
	e := g.scheduler.store.save(next)
	g.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	if _, e := g.PreviewScheduleRemoval(p, req); e == nil || e.Error() != "schedule_not_removable" {
		t.Fatal("retained unknown removed", e)
	}
	g.mu.Lock()
	next = cloneSchedules(g.scheduler.store.data)
	for i := 0; i < 128; i++ {
		next.Runs = append(next.Runs, ScheduleRun{ID: NewID(), Name: "independent", Service: spec.Service, DueAt: now, FinishedAt: &now, Status: "skipped", Code: "capacity"})
	}
	e = g.scheduler.store.save(next)
	g.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	review := removalReview(t, g, p, spec.Name)
	before := cloneSchedules(g.scheduler.store.data)
	if _, e := g.ExecuteScheduleRemoval(p, review.ID, "remove-after-retention"); e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(before.Runs, g.scheduler.store.data.Runs) {
		t.Fatal("removal rolled history")
	}
	approveSchedule(t, g, p, spec)
	if _, e := g.ExecuteScheduleRemoval(p, review.ID, "fresh-key"); e == nil {
		t.Fatal("retention restored authority")
	}
}
func TestScheduleRemovalDisabledOrphanAndReturnedPointer(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	approveSchedule(t, g, p, spec)
	r := removalReview(t, g, p, spec.Name)
	if _, e := g.ExecuteScheduleRemoval(p, r.ID, "promote"); e != nil {
		t.Fatal(e)
	}
	approveSchedule(t, g, p, spec)
	r = removalReview(t, g, p, spec.Name)
	original := *r.InstanceID
	*r.InstanceID = "changed"
	g.mu.Lock()
	g.state.Services = nil
	g.mu.Unlock()
	// The config version is unchanged in this deliberately isolated orphan fixture.
	result, e := g.ExecuteScheduleRemoval(p, r.ID, "orphan")
	if e != nil || result.InstanceID == nil || *result.InstanceID != original {
		t.Fatal("pointer alias or orphan rejected", result, e)
	}
	*result.InstanceID = "changed"
	got, e := g.ScheduleRemovalReceipt(p, r.ID, "orphan")
	if e != nil || *got.InstanceID != original {
		t.Fatal("receipt alias", got, e)
	}
}
func TestScheduleRemovalNewRunIdentityAndSchemaMonotonic(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	approveSchedule(t, g, p, spec)
	r := removalReview(t, g, p, spec.Name)
	if _, e := g.ExecuteScheduleRemoval(p, r.ID, "promote"); e != nil {
		t.Fatal(e)
	}
	spec.Enabled = true
	approveSchedule(t, g, p, spec)
	state, _ := g.ReadSchedules(p)
	id := state.Items[0].InstanceID
	due := *state.Items[0].NextAt
	setSchedulerClock(g, due)
	g.scheduleTick(due, false)
	run := awaitScheduleRun(t, g, p, "succeeded")
	if run.InstanceID != id || id == "" {
		t.Fatal("run identity lost", run)
	}
	spec.Enabled = false
	approveSchedule(t, g, p, spec)
	r = removalReview(t, g, p, spec.Name)
	if _, e := g.ExecuteScheduleRemoval(p, r.ID, "remove-new"); e != nil {
		t.Fatal(e)
	}
	if g.scheduler.store.data.Schema != 3 {
		t.Fatal("schema downgraded")
	}
	if !validSchedulerDisk(g.scheduler.store.data) {
		t.Fatal("invalid resulting disk")
	}
}
