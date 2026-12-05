package core

import (
	"happy.local/happy/internal/schedulecron"
	"strings"
	"time"
	_ "time/tzdata" // Container/host locale must not silently change daily schedules.
)

type ScheduleTiming struct {
	Mode         string `json:"mode"`
	Zone         string `json:"zone"`
	EverySeconds int    `json:"everySeconds,omitempty"`
	At           string `json:"at,omitempty"`
	Expression   string `json:"expression,omitempty"`
}

func timingLocation(t ScheduleTiming) (*time.Location, error) {
	if t.Zone == "" || t.Zone == "Local" || len(t.Zone) > 64 || strings.Contains(t.Zone, "..") {
		return nil, fail("invalid_schedule")
	}
	for _, r := range t.Zone {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '/' || r == '+' || r == '-') {
			return nil, fail("invalid_schedule")
		}
	}
	loc, e := time.LoadLocation(t.Zone)
	if e != nil {
		return nil, fail("invalid_schedule")
	}
	if t.Mode == "cron" && t.EverySeconds == 0 && t.At == "" {
		if _, err := schedulecron.Parse(t.Expression); err == nil {
			return loc, nil
		}
	}
	if t.Expression != "" {
		return nil, fail("invalid_schedule")
	}
	if t.Mode == "interval" && t.EverySeconds >= 10 && t.EverySeconds <= 86400 && t.At == "" {
		return loc, nil
	}
	if t.Mode == "daily" && t.EverySeconds == 0 && len(t.At) == 5 && t.At[2] == ':' {
		parsed, e := time.Parse("15:04", t.At)
		if e == nil && parsed.Format("15:04") == t.At {
			return loc, nil
		}
	}
	return nil, fail("invalid_schedule")
}

// Find every actual zone offset whose UTC validity interval can map this local
// wall minute, rather than trusting time.Date's undocumented gap/fold choice.
func dailyOccurrence(day time.Time, hour, minute int, loc *time.Location) (time.Time, bool) {
	wall := time.Date(day.Year(), day.Month(), day.Day(), hour, minute, 0, 0, time.UTC)
	low, high := wall.Add(-26*time.Hour), wall.Add(26*time.Hour)
	var earliest time.Time
	for probe := low; !probe.After(high); {
		local := probe.In(loc)
		_, offset := local.Zone()
		candidate := wall.Add(-time.Duration(offset) * time.Second)
		actual := candidate.In(loc)
		if actual.Year() == day.Year() && actual.Month() == day.Month() && actual.Day() == day.Day() && actual.Hour() == hour && actual.Minute() == minute && actual.Second() == 0 {
			if earliest.IsZero() || candidate.Before(earliest) {
				earliest = candidate
			}
		}
		_, end := local.ZoneBounds()
		if end.IsZero() || !end.After(probe) || end.After(high) {
			break
		}
		probe = end
	}
	return earliest, !earliest.IsZero()
}
func nextSchedule(t ScheduleTiming, after time.Time) (time.Time, error) {
	loc, e := timingLocation(t)
	if e != nil {
		return time.Time{}, e
	}
	if t.Mode == "cron" {
		expr, _ := schedulecron.Parse(t.Expression)
		next, err := expr.Next(after, loc)
		if err != nil {
			return time.Time{}, fail("invalid_schedule")
		}
		return next, nil
	}
	if t.Mode == "interval" {
		return after.UTC().Add(time.Duration(t.EverySeconds) * time.Second), nil
	}
	parsed, _ := time.Parse("15:04", t.At)
	local := after.In(loc)
	day := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, time.UTC)
	for i := 0; i < 370; i++ {
		if candidate, ok := dailyOccurrence(day, parsed.Hour(), parsed.Minute(), loc); ok && candidate.After(after) {
			return candidate.UTC(), nil
		}
		day = day.AddDate(0, 0, 1)
	}
	return time.Time{}, fail("invalid_schedule")
}
func advanceSchedule(t ScheduleTiming, due, now time.Time) (time.Time, uint64, error) {
	if t.Mode == "interval" {
		seconds := int64(t.EverySeconds)
		if seconds < 10 || seconds > 86400 {
			return time.Time{}, 0, fail("invalid_schedule")
		}
		elapsed := now.Unix() - due.Unix()
		if now.Nanosecond() < due.Nanosecond() {
			elapsed--
		}
		n := int64(1)
		if elapsed >= 0 {
			n = elapsed/seconds + 1
		}
		return time.Unix(due.Unix()+n*seconds, int64(due.Nanosecond())).UTC(), uint64(n), nil
	}
	next, e := nextSchedule(t, now)
	return next, 1, e
}
