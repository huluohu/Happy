package schedulecron

import (
	"errors"
	"time"
	_ "time/tzdata"
)

var ErrNoOccurrence = errors.New("cron_no_occurrence")

const (
	maxDates         = 2928
	maxWallMinutes   = 4096
	maxZoneIntervals = 16
	zoneWindow       = 26 * time.Hour
)

// Next returns the first qualifying instant strictly after after. A repeated
// local wall minute contributes only its earliest real occurrence; a missing
// wall minute contributes none. This differs deliberately from Cronie DST.
func (e Expression) Next(after time.Time, loc *time.Location) (time.Time, error) {
	if e.text == "" || loc == nil || after.Year() < 1 || after.Year() > 9999 {
		return time.Time{}, ErrNoOccurrence
	}
	local := after.In(loc)
	if local.Year() < 1 || local.Year() > 9999 {
		return time.Time{}, ErrNoOccurrence
	}
	day := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, time.UTC)
	resolutions := 0
	for n := 0; n < maxDates && day.Year() <= 9999; n++ {
		if e.matchesDate(day) {
			offsets, ok := dayOffsets(day, loc)
			if !ok {
				return time.Time{}, ErrNoOccurrence
			}
			var best time.Time
			if len(offsets) > 0 {
				for h := 0; h < 24; h++ {
					if e.fields[1]&(uint64(1)<<uint(h)) == 0 {
						continue
					}
					for m := 0; m < 60; m++ {
						if e.fields[0]&(uint64(1)<<uint(m)) == 0 {
							continue
						}
						if resolutions >= maxWallMinutes {
							return time.Time{}, ErrNoOccurrence
						}
						resolutions++
						wall := day.Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute)
						var earliest time.Time
						for _, offset := range offsets {
							candidate := wall.Add(-time.Duration(offset) * time.Second)
							actual := candidate.In(loc)
							if actual.Year() == day.Year() && actual.Month() == day.Month() && actual.Day() == day.Day() && actual.Hour() == h && actual.Minute() == m && actual.Second() == 0 {
								if earliest.IsZero() || candidate.Before(earliest) {
									earliest = candidate
								}
							}
						}
						// Compare AFTER choosing the first fold occurrence, not each offset: the
						// second occurrence must not become eligible when the first has passed.
						if !earliest.IsZero() && earliest.After(after) && (best.IsZero() || earliest.Before(best)) {
							best = earliest
						}
					}
				}
			}
			if !best.IsZero() {
				return best.UTC(), nil
			}
		}
		day = day.AddDate(0, 0, 1)
	}
	return time.Time{}, ErrNoOccurrence
}

// Collect actual UTC offset validity intervals whose wall projection intersects
// this complete civil day. Entirely skipped dates return no offsets, so even a
// minute-wide expression does not burn its resolution budget on a missing day.
// Offsets are bounded to the native IANA profile, not arbitrary TZ programs.
func dayOffsets(day time.Time, loc *time.Location) ([]int, bool) {
	endDay := day.AddDate(0, 0, 1)
	probe := day.Add(-zoneWindow)
	high := endDay.Add(zoneWindow)
	offsets := make([]int, 0, 4)
	for intervals := 0; probe.Before(high); intervals++ {
		if intervals >= maxZoneIntervals {
			return nil, false
		}
		local := probe.In(loc)
		_, offset := local.Zone()
		if offset < -int(zoneWindow/time.Second) || offset > int(zoneWindow/time.Second) {
			return nil, false
		}
		_, end := local.ZoneBounds()
		// Go 1.27.4 time.tzset reports the final POSIX-extension interval as
		// yearStart+365 days even in leap years. Only repair that exact stale
		// UTC year-end sentinel; arbitrary nonadvancing bounds still fail.
		if !end.IsZero() && !end.After(probe) {
			year := probe.UTC().Year()
			yearStart := time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC)
			yearEnd := yearStart.AddDate(1, 0, 0)
			sentinel := yearStart.AddDate(0, 0, 365)
			if sentinel.Before(yearEnd) && end.Equal(sentinel) && probe.Before(yearEnd) {
				end = yearEnd
			}
		}
		if end.IsZero() || end.After(high) {
			end = high
		}
		if !end.After(probe) {
			return nil, false
		}
		wallStart := probe.Add(time.Duration(offset) * time.Second)
		wallEnd := end.Add(time.Duration(offset) * time.Second)
		if wallStart.Before(endDay) && wallEnd.After(day) {
			seen := false
			for _, v := range offsets {
				seen = seen || v == offset
			}
			if !seen {
				offsets = append(offsets, offset)
			}
		}
		probe = end
	}
	return offsets, true
}
