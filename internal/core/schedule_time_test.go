package core

import (
	"testing"
	"time"
)

func TestScheduleDailyDSTWallIdentity(t *testing.T) {
	cases := []struct{ zone, at, after, want string }{
		{"America/New_York", "02:30", "2026-03-07T07:30:00Z", "2026-03-09T06:30:00Z"},
		{"America/New_York", "01:30", "2026-11-01T04:00:00Z", "2026-11-01T05:30:00Z"},
		{"America/New_York", "01:30", "2026-11-01T05:30:00Z", "2026-11-02T06:30:00Z"},
		{"Australia/Lord_Howe", "02:15", "2026-10-03T00:00:00Z", "2026-10-04T15:15:00Z"},
		{"Asia/Kathmandu", "10:00", "2026-11-01T00:00:00Z", "2026-11-01T04:15:00Z"},
		{"UTC", "10:00", "2026-11-01T10:00:00Z", "2026-11-02T10:00:00Z"},
	}
	for _, c := range cases {
		t.Run(c.zone+c.at+c.after, func(t *testing.T) {
			after, _ := time.Parse(time.RFC3339, c.after)
			n, e := nextSchedule(ScheduleTiming{Mode: "daily", Zone: c.zone, At: c.at}, after)
			if e != nil || n.Format(time.RFC3339) != c.want {
				t.Fatal(n, e, "want", c.want)
			}
		})
	}
}
func TestScheduleTimingStrictValidationAndIntervalUTC(t *testing.T) {
	now := time.Date(2026, 11, 1, 5, 59, 55, 0, time.UTC)
	n, e := nextSchedule(ScheduleTiming{Mode: "interval", Zone: "America/New_York", EverySeconds: 10}, now)
	if e != nil || !n.Equal(now.Add(10*time.Second)) {
		t.Fatal(n, e)
	}
	for _, v := range []ScheduleTiming{{Mode: "cron", Zone: "UTC"}, {Mode: "interval", Zone: "UTC", EverySeconds: 9}, {Mode: "interval", Zone: "UTC", EverySeconds: 86401}, {Mode: "interval", Zone: "UTC", EverySeconds: 10, At: "10:00"}, {Mode: "daily", Zone: "Local", At: "10:00"}, {Mode: "daily", Zone: "Missing/Zone", At: "10:00"}, {Mode: "daily", Zone: "../private", At: "10:00"}, {Mode: "daily", Zone: "UTC", At: "1:00"}, {Mode: "daily", Zone: "UTC", At: "24:00"}, {Mode: "daily", Zone: "UTC", At: "10:00", EverySeconds: 10}} {
		if _, e = nextSchedule(v, now); e == nil {
			t.Fatal("accepted invalid timing", v)
		}
	}
}
func TestScheduleIntervalLongMissedGapStillAdvancesBeyondNow(t *testing.T) {
	due := time.Date(1, 1, 1, 0, 0, 0, 900000000, time.UTC)
	now := time.Date(2026, 11, 2, 0, 0, 0, 100000000, time.UTC)
	next, _, e := advanceSchedule(ScheduleTiming{Mode: "interval", Zone: "UTC", EverySeconds: 10}, due, now)
	if e != nil || !next.After(now) || next.Sub(now) > 10*time.Second {
		t.Fatal("missed overflow causes repeated past trigger", next, e)
	}
	near := time.Date(2026, 11, 2, 0, 0, 0, 900000000, time.UTC)
	now = near.Add(9200 * time.Millisecond)
	next, _, e = advanceSchedule(ScheduleTiming{Mode: "interval", Zone: "UTC", EverySeconds: 10}, near, now)
	if e != nil || !next.Equal(near.Add(10*time.Second)) {
		t.Fatal(next, e)
	}
}
