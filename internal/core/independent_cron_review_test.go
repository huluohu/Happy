package core

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestIndependentHTTPShape(t *testing.T) {
	g, p := schedulerFixture(t)
	for _, c := range []struct{ name, timing string }{
		{"null-mode", `"timing":{"mode":null,"zone":"UTC","expression":"* * * * *"}`},
		{"null-zone", `"timing":{"mode":"cron","zone":null,"expression":"* * * * *"}`},
		{"null-expression", `"timing":{"mode":"cron","zone":"UTC","expression":null}`},
		{"wrong-expression", `"timing":{"mode":"cron","zone":"UTC","expression":4}`},
		{"duplicate-timing-irrelevant", `"timing":{"at":""},"timing":{"mode":"cron","zone":"UTC","expression":"* * * * *"}`},
		{"duplicate-timing-null", `"timing":null,"timing":{"mode":"cron","zone":"UTC","expression":"* * * * *"}`},
		{"case-alias-timing", `"Timing":{"everySeconds":0},"timing":{"mode":"cron","zone":"UTC","expression":"* * * * *"}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			raw := fmt.Sprintf(`{"name":"observe","service":"alpha","type":"service_status","enabled":false,"until":%q,%s}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339), c.timing)
			_, err := g.PreviewScheduleJSON(p, 0, json.RawMessage(raw))
			if err == nil {
				t.Fatal("invalid timing shape accepted")
			}
			t.Log(err)
		})
	}
}
func TestIndependentCronApprovalBinding(t *testing.T) {
	g, p := schedulerFixture(t)
	s := schedulerSpec()
	s.Timing = ScheduleTiming{Mode: "cron", Zone: "UTC", Expression: "  */5   * * * * "}
	pl, e := g.PreviewSchedule(p, 0, s)
	if e != nil {
		t.Fatal(e)
	}
	if pl.After.Timing.Expression != "*/5 * * * *" {
		t.Fatal(pl.After)
	}
	other, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "independent-session")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteSchedule(other, pl.ID, "independent-key"); e == nil || e.Error() != "approval_binding" {
		t.Fatal("transferred approval", e)
	}
	pl.After.Timing.Expression = "* * * * *"
	r, e := g.ExecuteSchedule(p, pl.ID, "independent-key")
	if e != nil || r.Status != "succeeded" {
		t.Fatal(r, e)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.scheduler.store.data.Items[s.Name].Spec.Timing.Expression != "*/5 * * * *" || g.scheduler.store.data.Receipts[0].Spec.Timing.Expression != "*/5 * * * *" {
		t.Fatal("mutated or noncanonical binding")
	}
	n := cloneSchedules(g.scheduler.store.data)
	n.Schema = 1
	n.Items = map[string]scheduleItem{}
	n.Receipts = nil
	if e = g.scheduler.store.save(n); e != nil || g.scheduler.store.data.Schema != 2 {
		t.Fatal("schema downgraded", e)
	}
}
