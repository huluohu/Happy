package core

import "testing"

func TestScheduleRemovalUnsettledReferenceScope(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	approveSchedule(t, g, p, spec)
	first := removalReview(t, g, p, spec.Name)
	if _, err := g.ExecuteScheduleRemoval(p, first.ID, "promote-reference"); err != nil {
		t.Fatal(err)
	}
	approveSchedule(t, g, p, spec)
	id := g.scheduler.store.data.Items[spec.Name].InstanceID
	review := removalReview(t, g, p, spec.Name)
	if _, err := g.ExecuteScheduleRemoval(p, review.ID, "remove-reference"); err != nil {
		t.Fatal(err)
	}
	baseline := cloneSchedules(g.scheduler.store.data)
	for _, tc := range []struct {
		name, id, status string
		valid            bool
	}{
		{"same-running", id, "running", false}, {"same-unknown", id, "unknown", false},
		{"same-cancelled", id, "cancelled", true}, {"same-succeeded", id, "succeeded", true},
		{"same-failed", id, "failed", true}, {"same-skipped", id, "skipped", true},
		{"same-blocked", id, "blocked", true},
		{"legacy-running", "", "running", false}, {"legacy-unknown", "", "unknown", false},
		{"different-name-legacy-running", "", "running", true}, {"different-name-legacy-unknown", "", "unknown", true},
		{"different-running", NewID(), "running", true}, {"different-unknown", NewID(), "unknown", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := cloneSchedules(baseline)
			name := spec.Name
			if tc.name == "different-name-legacy-running" || tc.name == "different-name-legacy-unknown" {
				name = "different"
			}
			d.Runs = append(d.Runs, ScheduleRun{ID: NewID(), InstanceID: tc.id, Name: name, Status: tc.status})
			if got := validScheduleInstanceReferences(d); got != tc.valid {
				t.Fatalf("reference valid=%v want=%v", got, tc.valid)
			}
		})
	}
}
