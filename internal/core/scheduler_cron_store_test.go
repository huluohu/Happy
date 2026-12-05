package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCronSchemaPromotesOnReceiptAndPreservesLegacy(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	path := filepath.Join(dir, "schedule.json")
	s := openSchedulerStore(path)
	defer s.close()
	old := cloneSchedules(s.data)
	if old.Schema != 1 {
		t.Fatal(old.Schema)
	}
	if err := s.save(old); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	s.close()
	s = openSchedulerStore(path)
	defer s.close()
	after, _ := os.ReadFile(path)
	if s.blocked || string(before) != string(after) {
		t.Fatal("legacy rewritten")
	}
	spec := ScheduleSpec{Name: "sample", Type: "service_status", Service: "alpha", Timing: ScheduleTiming{Mode: "cron", Zone: "UTC", Expression: "*/5 * * * *"}, Until: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	n := cloneSchedules(s.data)
	n.Version = 1
	n.Receipts = append(n.Receipts, scheduleReceiptRecord{ScheduleReceipt: ScheduleReceipt{ID: NewID(), PlanID: NewID(), Status: "succeeded", Version: 1}, Binding: string(make([]byte, 64)), KeyHash: string(make([]byte, 64)), At: time.Now(), Spec: spec})
	if validSchedulerDisk(n) {
		t.Fatal("schema1 accepted cron receipt")
	}
	if err := s.save(n); err != nil {
		t.Fatal(err)
	}
	if s.data.Schema != 2 {
		t.Fatal("cron not promoted", s.data.Schema)
	}
	s.close()
	s = openSchedulerStore(path)
	defer s.close()
	if s.blocked || s.data.Schema != 2 {
		t.Fatal("schema2 reload", s.blocked)
	}
	n = cloneSchedules(s.data)
	n.Receipts = nil
	if err := s.save(n); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	var d schedulerDisk
	json.Unmarshal(raw, &d)
	if d.Schema != 2 {
		t.Fatal("schema downgraded")
	}
}
