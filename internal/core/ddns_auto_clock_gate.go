package core

import (
	"time"

	"happy.local/happy/internal/autoddnsmodel"
)

// commitAutoClockObservationLocked persists only the observed global clock
// for a tick with no run to reserve. The caller holds g.mu and samples now
// under that lock. A controller must disarm on rollback or save uncertainty;
// this primitive neither arms a policy nor grants permission for I/O. A
// tick reserving a run must commit clock and reservation together instead.
func (g *Gateway) commitAutoClockObservationLocked(now time.Time) error {
	if g.closed || g.state.WriteBlocked || g.state.Identity == nil || g.state.Schema != autoDNSSchema || g.state.AutoDNS == nil || g.writer == nil {
		return fail("auto_commit_unavailable")
	}
	const clockLayout = "2006-01-02T15:04:05.000000000Z"
	stamp := now.UTC().Format(clockLayout)
	sample, err := autoddnsmodel.ParseUTC(stamp)
	if err != nil {
		return err
	}
	view, err := decodeAutoDomain(g.state.AutoDNS)
	if err != nil {
		return err
	}
	header := view.header
	previous, _ := autoddnsmodel.ParseUTC(header.LastObservedClock)
	if sample.Before(previous) {
		return autoddnsmodel.ErrClockRollback
	}
	if sample.Equal(previous) {
		return nil
	}
	if header.Version == autoddnsmodel.MaxCounter {
		return fail("auto_transition_invalid")
	}
	header.Version++
	header.LastObservedClock = stamp
	replacement := *g.state.AutoDNS
	replacement.Header, err = autoEncodeMeta("header", header, autoHeaderSlotBytes)
	if err != nil {
		return err
	}
	_, err = g.commitAutoReplacementLocked(&replacement)
	return err
}
