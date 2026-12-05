package core

import (
	"encoding/json"
	"testing"
	"time"
)

// JSON exercises the proposed wire shape without assuming a new Go field exists.
func TestScheduleCronRecoveryTiming(t *testing.T) {
	cases := []struct{ zone, cron, after, want string }{
		{"UTC", "*/15 * * * *", "2026-11-18T10:00:00Z", "2026-11-18T10:15:00Z"},
		{"America/New_York", "30 2 * * *", "2026-03-07T07:30:00Z", "2026-03-09T06:30:00Z"},
		{"America/New_York", "30 1 * * *", "2026-11-01T04:00:00Z", "2026-11-01T05:30:00Z"},
		{"America/New_York", "30 1 * * *", "2026-11-01T05:30:00Z", "2026-11-02T06:30:00Z"},
	}
	for _, c := range cases {
		t.Run(c.zone+c.after, func(t *testing.T) {
			raw, err := json.Marshal(map[string]string{"mode": "cron", "zone": c.zone, "expression": c.cron})
			if err != nil {
				t.Fatal(err)
			}
			var timing ScheduleTiming
			if err := json.Unmarshal(raw, &timing); err != nil {
				t.Fatal(err)
			}
			after, err := time.Parse(time.RFC3339, c.after)
			if err != nil {
				t.Fatal(err)
			}
			got, err := nextSchedule(timing, after)
			if err != nil || got.Format(time.RFC3339) != c.want {
				t.Fatalf("nextSchedule=%v, %v; want %s", got, err, c.want)
			}
		})
	}
}
