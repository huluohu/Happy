package core

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestIndependentPostfixShapes(t *testing.T) {
	g, p := schedulerFixture(t)
	for _, timing := range []string{`{"mode":"cron","zone":"UTC","expression":"* * * * *","expression":"*/5 * * * *"}`, `{"mode":"cron","zone":"UTC","Expression":"* * * * *"}`, `{"mode":"cron","mode":null,"zone":"UTC","expression":"* * * * *"}`, `{"mode":"cron","zone":"UTC","everySeconds":null,"expression":"* * * * *"}`, `{"mode":"cron","zone":"UTC","expression":"* * * * *","\u0065xpression":"* * * * *"}`} {
		raw := json.RawMessage(fmt.Sprintf(`{"name":"observe","service":"alpha","type":"service_status","enabled":false,"until":%q,"timing":%s}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339), timing))
		if _, err := g.PreviewScheduleJSON(p, 0, raw); err == nil || err.Error() != "invalid_input" {
			t.Errorf("accepted or misclassified %s: %v", timing, err)
		}
		_, want := g.PreviewSchedule(Principal{}, 0, ScheduleSpec{})
		_, got := g.PreviewScheduleJSON(Principal{}, 0, raw)
		if want == nil || got == nil || got.Error() != want.Error() {
			t.Fatalf("authorization precedence changed want %v got %v", want, got)
		}
	}
}
