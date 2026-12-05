package core

import (
	"encoding/json"
	"testing"
)

func TestScheduleRemovalLegacyRecreationPublicFlow(t *testing.T) {
	g, p := schedulerFixture(t)
	spec := schedulerSpec()
	saved := approveSchedule(t, g, p, spec)
	state, _ := g.ReadSchedules(p)
	review, e := g.PreviewScheduleRemoval(p, ScheduleRemovalRequest{Version: state.Version, Name: spec.Name, Revision: state.Items[0].Revision})
	if e != nil {
		t.Fatal("disabled legacy plan must be removable", e)
	}
	if review.Operation != "remove" || review.InstanceID != nil || review.Before.Name != spec.Name {
		t.Fatal(review)
	}
	before := cloneSchedules(g.scheduler.store.data)
	receipt, e := g.ExecuteScheduleRemoval(p, review.ID, "remove-original")
	if e != nil || receipt.Status != "succeeded" || receipt.Version != before.Version+1 {
		t.Fatal(receipt, e)
	}
	state, _ = g.ReadSchedules(p)
	if len(state.Items) != 0 || len(state.Runs) != len(before.Runs) || g.scheduler.store.data.Schema != 3 {
		t.Fatal(state)
	}
	if r, e := g.ExecuteScheduleRemoval(p, review.ID, "remove-original"); e != nil || r.ID != receipt.ID {
		t.Fatal("idempotency", r, e)
	}
	newSave := approveSchedule(t, g, p, spec)
	state, _ = g.ReadSchedules(p)
	raw, _ := json.Marshal(state.Items[0])
	var item map[string]any
	json.Unmarshal(raw, &item)
	id, ok := item["instanceId"].(string)
	if !ok || len(id) != 48 {
		t.Fatalf("recreated item needs new identity: %s", raw)
	}
	if _, e := g.ExecuteScheduleRemoval(p, review.ID, "other-key"); e == nil {
		t.Fatal("old review removed new definition")
	}
	if r, e := g.ScheduleRemovalReceipt(p, review.ID, "remove-original"); e != nil || r.ID != receipt.ID || r.InstanceID != nil {
		t.Fatal("history changed", r, e)
	}
	state, _ = g.ReadSchedules(p)
	if len(state.Items) != 1 || state.Items[0].Revision != newSave.Version {
		t.Fatal("old receipt changed new item")
	}
	if saved.Version >= newSave.Version {
		t.Fatal("version not monotonic")
	}
}
