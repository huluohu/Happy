package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestIndependentRemovalRejectsUnsettledRemovedLegacyName(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	approveSchedule(t, g, p, spec)
	review := removalReview(t, g, p, spec.Name)
	if _, e := g.ExecuteScheduleRemoval(p, review.ID, "legacy-independent"); e != nil {
		t.Fatal(e)
	}
	baseline := cloneSchedules(g.scheduler.store.data)
	for _, tc := range []struct {
		name, status, instance string
		blocked                bool
	}{
		{spec.Name, "running", "", true}, {spec.Name, "unknown", "", true},
		{spec.Name, "cancelled", "", false}, {"different", "unknown", "", false},
		{spec.Name, "unknown", NewID(), false},
	} {
		t.Run(tc.name+"-"+tc.status+"-"+tc.instance, func(t *testing.T) {
			d := cloneSchedules(baseline)
			now := g.now().UTC()
			run := ScheduleRun{ID: NewID(), InstanceID: tc.instance, Name: tc.name, Service: spec.Service, DueAt: now, StartedAt: &now, Status: tc.status}
			if tc.status != "running" {
				run.FinishedAt = &now
				run.Code = "cancelled"
				if tc.status == "unknown" {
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
			if s.blocked != tc.blocked {
				t.Errorf("removed legacy name with %s / instance=%q blocked=%v want=%v", tc.status, tc.instance, s.blocked, tc.blocked)
			}
			after, e := os.ReadFile(path)
			if e != nil || string(after) != string(raw) {
				t.Fatal("rewrote evidence", e)
			}
		})
	}
}
