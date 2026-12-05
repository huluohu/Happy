package core

import (
	"encoding/json"
	"testing"
)

func TestIndependentScheduleLastVersionAndReceipt(t *testing.T) {
	g, p := schedulerFixture(t)
	const ceiling uint64 = 1 << 60
	g.scheduler.store.data.Version = ceiling - 1
	spec := schedulerSpec()
	plan, e := g.PreviewSchedule(p, ceiling-1, spec)
	if e != nil {
		t.Fatal(e)
	}
	writes := 0
	original := g.scheduler.store.write
	g.scheduler.store.write = func(b []byte) error {
		writes++
		var d schedulerDisk
		if e := json.Unmarshal(b, &d); e != nil {
			return e
		}
		if d.Version != ceiling || !validSchedulerDisk(d) {
			t.Fatalf("invalid final snapshot: version=%d", d.Version)
		}
		return original(b)
	}
	receipt, e := g.ExecuteSchedule(p, plan.ID, "last-legal-version")
	if e != nil || receipt.Status != "succeeded" || receipt.Version != ceiling || writes != 1 {
		t.Fatalf("last legal: receipt=%+v err=%v writes=%d", receipt, e, writes)
	}
	reopened := openSchedulerStore(g.scheduler.store.file.path)
	defer reopened.close()
	if reopened.blocked || reopened.data.Version != ceiling {
		t.Fatal("final legal disk cannot reopen")
	}
	for _, read := range []func(Principal, string, string) (ScheduleReceipt, error){g.ScheduleReceipt, g.ExecuteSchedule} {
		got, e := read(p, plan.ID, "last-legal-version")
		if e != nil || got != receipt || writes != 1 {
			t.Fatalf("historical receipt: %+v %v writes=%d", got, e, writes)
		}
	}
	next, e := g.PreviewSchedule(p, ceiling, spec)
	if e != nil {
		t.Fatal(e)
	}
	_, e = g.ExecuteSchedule(p, next.ID, "cannot-advance-version")
	if e == nil || e.Error() != "schedule_capacity" || writes != 1 || g.scheduler.store.blocked || g.scheduler.store.data.Version != ceiling {
		t.Fatalf("ceiling: %v writes=%d", e, writes)
	}
}
