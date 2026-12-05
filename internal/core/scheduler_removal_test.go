package core

import "testing"

func TestScheduleVersionCeilingRejectsSaveBeforeWrite(t *testing.T) {
	g, p := schedulerFixture(t)
	g.scheduler.store.data.Version = 1 << 60
	spec := schedulerSpec()
	plan, e := g.PreviewSchedule(p, 1<<60, spec)
	if e != nil {
		t.Fatal("preview", e)
	}
	writes := 0
	g.scheduler.store.write = func([]byte) error { writes++; return nil }
	_, e = g.ExecuteSchedule(p, plan.ID, "version-ceiling")
	if e == nil || e.Error() != "schedule_capacity" || writes != 0 || g.scheduler.store.data.Version != 1<<60 || g.scheduler.store.blocked {
		t.Fatalf("ceiling must reject without write: error=%v writes=%d version=%d blocked=%v", e, writes, g.scheduler.store.data.Version, g.scheduler.store.blocked)
	}
}
