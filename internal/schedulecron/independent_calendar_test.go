package schedulecron

import (
	"testing"
	"time"
)

func TestIndependentCalendar(t *testing.T) {
	for _, c := range []struct{ e, z, a, w string }{
		{"0 0 1-31 * 1", "UTC", "2026-11-18T00:00:00Z", "2026-11-19T00:00:00Z"},
		{"0 0 * * 1", "UTC", "2026-11-18T00:00:00Z", "2026-11-23T00:00:00Z"},
		{"0 0 */2 * 1", "UTC", "2026-11-18T00:00:00Z", "2026-11-23T00:00:00Z"},
		{"* * * * *", "Pacific/Apia", "2011-12-30T09:59:00Z", "2011-12-30T10:00:00Z"},
		{"45 1 * * *", "Australia/Lord_Howe", "2026-04-04T14:45:00Z", "2026-04-05T15:15:00Z"},
		{"* * * * *", "America/New_York", "2026-11-01T05:59:00Z", "2026-11-01T07:00:00Z"},
		{"* * * * *", "America/New_York", "2040-12-31T20:00:00Z", "2040-12-31T20:01:00Z"},
		{"* * * * *", "Australia/Sydney", "2040-12-31T00:00:00Z", "2040-12-31T00:01:00Z"},
	} {
		t.Run(c.z+c.a, func(t *testing.T) {
			e, err := Parse(c.e)
			if err != nil {
				t.Fatal(err)
			}
			l, _ := time.LoadLocation(c.z)
			a, _ := time.Parse(time.RFC3339, c.a)
			got, err := e.Next(a, l)
			if err != nil || got.Format(time.RFC3339) != c.w {
				t.Fatalf("got %v %v want %s", got, err, c.w)
			}
		})
	}
}
