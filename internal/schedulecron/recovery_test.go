package schedulecron

import (
	"strings"
	"testing"
	"time"
)

func TestRecoveredParserValidation(t *testing.T) {
	for _, input := range []string{"* * * * *", "*/15 9-17 * * 1-5", "0 0 29 2 *", "0 0 31 2 1", "0 0 * * 7", "0,15,30,45 1-23/2 * 1,6,12 *"} {
		t.Run(input, func(t *testing.T) {
			if _, e := Parse(input); e != nil {
				t.Fatal(e)
			}
		})
	}
	for _, input := range []string{"", "@daily", "* * * * * *", "00 * * * *", "+1 * * * *", "1/2 * * * *", "*,1 * * * *", "1,* * * * *", "60 * * * *", "* 24 * * *", "0 0 31 2 *", "*/0 * * * *", "1-0 * * * *", "*\t* * * *", "* * * * MON", "* * * * 8", strings.Repeat(" ", 129)} {
		t.Run("reject "+input, func(t *testing.T) {
			if _, e := Parse(input); e == nil {
				t.Fatal("accepted", input)
			}
		})
	}
	e, err := Parse("  */15   9-17 * * 1-5  ")
	if err != nil || e.String() != "*/15 9-17 * * 1-5" {
		t.Fatal(e, err)
	}
}
func TestRecoveredNextCalendar(t *testing.T) {
	for _, c := range []struct{ expr, zone, after, want string }{
		{"*/15 * * * *", "UTC", "2026-11-18T10:00:00Z", "2026-11-18T10:15:00Z"},
		{"30 2 * * *", "America/New_York", "2026-03-07T07:30:00Z", "2026-03-09T06:30:00Z"},
		{"30 1 * * *", "America/New_York", "2026-11-01T04:00:00Z", "2026-11-01T05:30:00Z"},
		{"30 1 * * *", "America/New_York", "2026-11-01T05:30:00Z", "2026-11-02T06:30:00Z"},
		{"15 2 * * *", "Australia/Lord_Howe", "2026-10-03T00:00:00Z", "2026-10-04T15:15:00Z"},
		{"0 10 * * *", "Asia/Kathmandu", "2026-11-01T00:00:00Z", "2026-11-01T04:15:00Z"},
		{"0 0 29 2 *", "UTC", "2025-03-01T00:00:00Z", "2028-02-29T00:00:00Z"},
		{"0 0 31 2 1", "UTC", "2026-02-01T00:00:00Z", "2026-02-02T00:00:00Z"},
	} {
		t.Run(c.expr+c.zone+c.after, func(t *testing.T) {
			e, err := Parse(c.expr)
			if err != nil {
				t.Fatal(err)
			}
			loc, err := time.LoadLocation(c.zone)
			if err != nil {
				t.Fatal(err)
			}
			after, err := time.Parse(time.RFC3339, c.after)
			if err != nil {
				t.Fatal(err)
			}
			got, err := e.Next(after, loc)
			if err != nil || got.Format(time.RFC3339) != c.want {
				t.Fatal(got, err, c.want)
			}
		})
	}
}
