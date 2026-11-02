package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestSchedulerStorageDefaultOffDamageAndRunningRecovery(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("native filesystem custody not qualified")
	}
	d := t.TempDir()
	os.Chmod(d, 0700)
	path := filepath.Join(d, "state.json.schedules.json")
	s := openSchedulerStore(path)
	defer s.close()
	if s.blocked || len(s.data.Items) != 0 {
		t.Fatal("default", s.blocked)
	}
	if _, e := os.Stat(path); !os.IsNotExist(e) {
		t.Fatal("default wrote")
	}
	now := time.Now().UTC()
	next := cloneSchedules(s.data)
	next.Runs = append(next.Runs, ScheduleRun{ID: NewID(), Name: "sample", Service: "alpha", DueAt: now, StartedAt: &now, Status: "running"})
	if e := s.save(next); e != nil {
		t.Fatal(e)
	}
	s.close()
	s = openSchedulerStore(path)
	defer s.close()
	if s.blocked || len(s.data.Runs) != 1 || s.data.Runs[0].Status != "running" {
		t.Fatal("disk changed before gateway recovery", s.data, s.blocked)
	}
	damaged := []byte("SYNTHETIC_SCHEDULER_DAMAGE")
	os.WriteFile(path, damaged, 0600)
	if e := s.save(s.data); e == nil || !s.blocked {
		t.Fatal("runtime damage not fenced")
	}
	raw, _ := os.ReadFile(path)
	if string(raw) != string(damaged) {
		t.Fatal("evidence overwritten")
	}
}
func TestSchedulerRetentionPreservesRunningIntent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("native custody not qualified")
	}
	d := t.TempDir()
	os.Chmod(d, 0700)
	s := openSchedulerStore(filepath.Join(d, "state.json.schedules.json"))
	defer s.close()
	next := cloneSchedules(s.data)
	id := NewID()
	now := time.Now().UTC()
	next.Runs = append(next.Runs, ScheduleRun{ID: id, Name: "sample", Service: "alpha", DueAt: now, StartedAt: &now, Status: "running"})
	for i := 0; i < 150; i++ {
		next.Runs = append(next.Runs, ScheduleRun{ID: NewID(), Name: "sample", Service: "alpha", DueAt: now, FinishedAt: &now, Status: "skipped", Code: "capacity"})
	}
	if e := s.save(next); e != nil {
		t.Fatal(e)
	}
	if len(s.data.Runs) != 128 || s.data.Runs[0].ID != id {
		t.Fatal("live durable intent evicted", len(s.data.Runs))
	}
}
func TestSchedulerSemanticallyDamagedSnapshotFencesWithoutReset(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("native custody not qualified")
	}
	now := time.Now().UTC()
	future := now.Add(time.Minute)
	base := schedulerDisk{Schema: 1, Version: 1, Items: map[string]scheduleItem{"sample": {Spec: ScheduleSpec{Name: "sample", Type: "service_status", Service: "alpha", Enabled: true, Timing: ScheduleTiming{Mode: "interval", Zone: "UTC", EverySeconds: 10}, Until: now.Add(time.Hour).Format(time.RFC3339)}, Revision: 1, Condition: "scheduled", NextAt: &future, Grant: scheduleGrant{Actor: "synthetic-actor", Epoch: "synthetic-epoch", AuthVersion: 1}}}, Runs: []ScheduleRun{}, Receipts: []scheduleReceiptRecord{}}
	if !validSchedulerDisk(base) {
		t.Fatal("invalid baseline fixture")
	}
	mutations := []func(*schedulerDisk){
		func(d *schedulerDisk) { i := d.Items["sample"]; i.NextAt = nil; d.Items["sample"] = i },
		func(d *schedulerDisk) { i := d.Items["sample"]; i.Spec.Enabled = false; d.Items["sample"] = i },
		func(d *schedulerDisk) { i := d.Items["sample"]; i.Code = "SYNTHETIC_SECRET"; d.Items["sample"] = i },
		func(d *schedulerDisk) { i := d.Items["sample"]; i.Grant.AuthVersion = 0; d.Items["sample"] = i },
		func(d *schedulerDisk) {
			d.Runs = []ScheduleRun{{ID: NewID(), Name: "sample", Service: "alpha", DueAt: now, Status: "succeeded", FinishedAt: &now}}
		},
	}
	for index, mutate := range mutations {
		d := cloneSchedules(base)
		mutate(&d)
		root := t.TempDir()
		os.Chmod(root, 0700)
		path := filepath.Join(root, "state.json.schedules.json")
		raw, _ := json.Marshal(d)
		os.WriteFile(path, raw, 0600)
		s := openSchedulerStore(path)
		if !s.blocked {
			t.Errorf("semantic corruption%d trusted", index)
		}
		s.close()
		after, _ := os.ReadFile(path)
		if string(after) != string(raw) {
			t.Fatal("damaged evidence overwritten")
		}
	}
}
