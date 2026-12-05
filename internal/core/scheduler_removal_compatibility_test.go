package core

import "testing"

// Literal fb76 validator with method rename only, preserving old format boundary.
func validSchedulerDiskBeforeRemoval(d schedulerDisk) bool {
	if (d.Schema != 1 && d.Schema != 2) || d.Items == nil || len(d.Items) > 32 || len(d.Runs) > 128 || len(d.Receipts) > 64 || d.Version > 1<<60 {
		return false
	}

	for name, i := range d.Items {
		if d.Schema == 1 && (i.Spec.Timing.Mode == "cron" || i.Spec.Timing.Expression != "") {
			return false
		}
		if i.Spec.Name != name || !validScheduleSpec(i.Spec) || i.Revision == 0 || i.Revision > d.Version || i.Grant.Actor == "" || len(i.Grant.Actor) > 256 || i.Grant.Epoch == "" || len(i.Grant.Epoch) > 128 || i.Grant.AuthVersion == 0 || !scheduleCode(i.Code) {
			return false
		}
		switch i.Condition {
		case "disabled":
			if i.Spec.Enabled || i.NextAt != nil || i.Code != "" {
				return false
			}
		case "scheduled", "running":
			if !i.Spec.Enabled || i.NextAt == nil || i.NextAt.IsZero() || i.Code != "" {
				return false
			}
		case "blocked":
			if !i.Spec.Enabled || i.NextAt != nil || i.Code == "" {
				return false
			}
		default:
			return false
		}
	}
	seen := map[string]bool{}
	for _, r := range d.Runs {
		if len(r.ID) != 48 || seen[r.ID] || !namePattern.MatchString(r.Name) || !namePattern.MatchString(r.Service) || r.DueAt.IsZero() || !scheduleCode(r.Code) {
			return false
		}
		seen[r.ID] = true
		if r.StartedAt != nil && r.StartedAt.IsZero() || r.FinishedAt != nil && r.FinishedAt.IsZero() {
			return false
		}
		switch r.Status {
		case "running":
			if r.StartedAt == nil || r.FinishedAt != nil || r.Result != nil || r.Code != "" {
				return false
			}
		case "succeeded":
			if r.StartedAt == nil || r.FinishedAt == nil || r.Result == nil || r.Code != "" {
				return false
			}
		case "skipped":
			if r.FinishedAt == nil || r.Result != nil || (r.Code != "missed" && r.Code != "overlap" && r.Code != "capacity") {
				return false
			}
		case "cancelled":
			if r.StartedAt == nil || r.FinishedAt == nil || r.Result != nil || (r.Code != "cancelled" && r.Code != "timeout") {
				return false
			}
		case "unknown":
			if r.StartedAt == nil || r.FinishedAt == nil || r.Result != nil || r.Code != "interrupted" {
				return false
			}
		case "blocked":
			if r.FinishedAt == nil || r.Result != nil || r.Code == "" {
				return false
			}
		default:
			return false
		}
		if r.Result != nil && (!scheduleRuntime(r.Result.Runtime) || r.Result.ObservedAt.IsZero()) {
			return false
		}
	}

	for _, r := range d.Receipts {
		if d.Schema == 1 && (r.Spec.Timing.Mode == "cron" || r.Spec.Timing.Expression != "") {
			return false
		}
		if len(r.ID) != 48 || len(r.PlanID) != 48 || r.Status != "succeeded" || r.Version > d.Version || !validScheduleSpec(r.Spec) || len(r.Binding) != 64 || len(r.KeyHash) != 64 {
			return false
		}
	}
	return true
}

func TestScheduleRemovalLegacyUpdateAndOldReader(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	approveSchedule(t, g, p, spec)
	spare := spec
	spare.Name = "legacy-spare"
	approveSchedule(t, g, p, spare)
	review := removalReview(t, g, p, spec.Name)
	if g.scheduler.store.data.Schema != 1 {
		t.Fatal("preview promoted format")
	}
	if _, e := g.ExecuteScheduleRemoval(p, review.ID, "promote-compat"); e != nil {
		t.Fatal(e)
	}
	approveSchedule(t, g, p, spare)
	if g.scheduler.store.data.Items[spare.Name].InstanceID != "" {
		t.Fatal("legacy update invented identity")
	}
	if !validSchedulerDisk(g.scheduler.store.data) || validSchedulerDiskBeforeRemoval(g.scheduler.store.data) {
		t.Fatal("format boundary")
	}
	approveSchedule(t, g, p, spec)
	first := g.scheduler.store.data.Items[spec.Name].InstanceID
	review = removalReview(t, g, p, spec.Name)
	if _, e := g.ExecuteScheduleRemoval(p, review.ID, "remove-new-instance"); e != nil {
		t.Fatal(e)
	}
	approveSchedule(t, g, p, spec)
	second := g.scheduler.store.data.Items[spec.Name].InstanceID
	if first == "" || second == "" || first == second {
		t.Fatal("incarnation reused")
	}
	if g.scheduler.store.data.Schema != 3 || !validSchedulerDisk(g.scheduler.store.data) {
		t.Fatal("invalid schema3")
	}
}
