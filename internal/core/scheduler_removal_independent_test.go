package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestIndependentRemovalRejectsUnsettledRemovedIncarnation(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	approveSchedule(t, g, p, spec)
	first := removalReview(t, g, p, spec.Name)
	if _, e := g.ExecuteScheduleRemoval(p, first.ID, "promote-for-independent"); e != nil {
		t.Fatal(e)
	}
	approveSchedule(t, g, p, spec)
	item := g.scheduler.store.data.Items[spec.Name]
	review := removalReview(t, g, p, spec.Name)
	if _, e := g.ExecuteScheduleRemoval(p, review.ID, "remove-for-independent"); e != nil {
		t.Fatal(e)
	}
	baseline := cloneSchedules(g.scheduler.store.data)
	for _, status := range []string{"running", "unknown", "cancelled"} {
		t.Run(status, func(t *testing.T) {
			d := cloneSchedules(baseline)
			now := g.now().UTC()
			run := ScheduleRun{ID: NewID(), InstanceID: item.InstanceID, Name: spec.Name, Service: spec.Service, DueAt: now, StartedAt: &now, Status: status}
			if status != "running" {
				run.FinishedAt = &now
				run.Code = "cancelled"
				if status == "unknown" {
					run.Code = "interrupted"
				}
			}
			d.Runs = append(d.Runs, run)
			raw, e := json.Marshal(d)
			if e != nil {
				t.Fatal(e)
			}
			dir := t.TempDir()
			if e = os.Chmod(dir, 0700); e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(dir, "schedules.json")
			if e = os.WriteFile(path, raw, 0600); e != nil {
				t.Fatal(e)
			}
			s := openSchedulerStore(path)
			defer s.close()
			wantBlocked := status != "cancelled"
			if s.blocked != wantBlocked {
				t.Errorf("removed incarnation with %s run: blocked=%v want=%v", status, s.blocked, wantBlocked)
			}
			after, e := os.ReadFile(path)
			if e != nil || string(after) != string(raw) {
				t.Fatal("evidence rewritten", e)
			}
		})
	}
}
