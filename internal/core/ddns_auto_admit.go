package core

import (
	"encoding/json"
	"time"

	"happy.local/happy/internal/autoddnsmodel"
)

const autoDDNSUTCLayout = "2006-01-02T15:04:05.000000000Z"
const autoDDNSFirstWindow = 5 * time.Second

type autoDDNSReservedRun struct {
	run       autoddnsmodel.RunEvidence
	authority *principalAuthority
	applied   uint64
	until     time.Time
}

// reserveAutoDDNSDue consumes only the exact first reviewed time window. It
// doesn't authorize expected content, call the network or prepare an update.
// The separate observation/dispatch will need exact active ledger identity,
// authority expiry checks around I/O and a budgeted, durable write fence.
func (g *Gateway) reserveAutoDDNSDue(p Principal, id string) (*autoDDNSReservedRun, error) {
	return g.reserveAutoDDNSDueExact(p, id, nil)
}
func (g *Gateway) reserveAutoDDNSDueExact(p Principal, id string, expected *autoDNSRearmLease) (*autoDDNSReservedRun, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.autoDNSPasswordOwnerLocked(p); e != nil {
		return nil, e
	}
	bad := func() (*autoDDNSReservedRun, error) { return nil, fail("auto_due_unavailable") }
	for i, lease := range g.autoDNSRearmLeases {
		if lease == nil || lease.review.authority != p.authority || lease.review.id != id || expected != nil && lease != expected {
			continue
		}
		r := lease.review
		now := g.now().UTC()
		current, e := g.previewAutoDDNSRearmLocked(p, id, r.instance, r.revision, now, false)
		if e != nil || now.Before(lease.lastObserved) || !sameAutoDNSRearmPin(current, r.preview) {
			g.autoDNSRearmLeases[i] = nil
			if e != nil {
				return nil, e
			}
			return bad()
		}
		due := r.preview.firstFuture
		if now.Before(due) {
			lease.lastObserved = now
			return nil, nil
		}
		g.autoDNSRearmLeases[i] = nil
		if !now.Before(due.Add(autoDDNSFirstWindow)) {
			// Consume the approval even when no tick was allowed, and make the
			// elapsed window observable to a later cold rearm, not a replay target.
			if e = g.commitAutoClockObservationLocked(now); e != nil {
				return nil, e
			}
			return bad()
		}
		// The late-window path above must still record the observed
		// clock. A valid-window run cannot reserve a slot or fence DNS
		// without the exact queued console review's credential custody.
		work := g.autoDNSConsoleTimer
		if work != nil && work.lease == lease && !g.ddnsConsoleCredentialCurrentLocked(work.review) {
			return bad()
		}
		view, e := decodeAutoDomain(g.state.AutoDNS)
		if e != nil {
			return nil, e
		}
		if view.header.Version == autoddnsmodel.MaxCounter {
			return bad()
		}
		activeSlot := -1
		for j := 256; j < len(view.runs); j++ {
			if view.runs[j] == nil {
				activeSlot = j
				break
			}
		}
		q := *view.policies[i]
		consumed, _ := autoddnsmodel.ParseUTC(q.Counters.LastConsumedDueUTC)
		if activeSlot < 0 || q.Counters.RunsTotal >= 32 || !due.After(consumed) {
			return bad()
		}
		stamp := now.Format(autoDDNSUTCLayout)
		if _, e = autoddnsmodel.ParseUTC(stamp); e != nil {
			return nil, e
		}
		q.Counters.LastRunSeq++
		q.Counters.RunsTotal++
		q.Counters.LastConsumedDueUTC = due.Format(autoDDNSUTCLayout)
		q.Counters.LastObservedClock = stamp
		run := autoddnsmodel.RunEvidence{ID: NewID(), PolicyID: q.ID, InstanceID: q.InstanceID,
			Revision: q.Revision, RunSeq: q.Counters.LastRunSeq, Actor: q.Actor, Service: q.Service,
			ConfigVersion: g.state.Version, DueAt: q.Counters.LastConsumedDueUTC, StartedAt: stamp,
			Phase: "reserved", Status: "running", Code: "auto_reserved", Target: q.Target}
		n := *g.state.AutoDNS
		n.Policies = append([]json.RawMessage(nil), n.Policies...)
		n.Runs = append([]json.RawMessage(nil), n.Runs...)
		n.Policies[i], e = autoEncodeMeta("policy", q, autoPolicySlotBytes)
		if e != nil {
			return nil, e
		}
		n.Runs[activeSlot], e = autoddnsmodel.EncodeRunSlot(&run)
		if e != nil {
			return nil, e
		}
		header := view.header
		header.Version++
		header.LastObservedClock = stamp
		n.Header, e = autoEncodeMeta("header", header, autoHeaderSlotBytes)
		if e != nil {
			return nil, e
		}
		if _, e = g.commitAutoReplacementLocked(&n); e != nil {
			return nil, e
		}

		owner := g.autoDNSPasswordOwnerLocked(p)
		after := g.now().UTC()
		ownerLive := owner == nil && after.Before(p.authority.expires)
		late := !after.Before(due.Add(autoDDNSFirstWindow))
		token := &autoDDNSReservedRun{run, p.authority, g.state.AppliedVersion, r.preview.until}
		if !ownerLive || after.Before(now) || late || !after.Before(r.preview.until) || after.Before(due) {
			// A known ACK arrived too late, before a read token could escape.
			// Retire only that exact reserved record while the same owner and
			// scope are still live. Preserve the clock, reservation history
			// and any independent fencing; ambiguity/rollback stays fenced.
			if ownerLive && late && !after.Before(now) && after.Before(r.preview.until) {
				if e = g.settleLateAutoDNSReadLeaseLocked(token, after); e != nil {
					return nil, e
				}
			}
			return bad()
		}
		g.autoDNSReservedCandidates[activeSlot-256] = token
		return token, nil
	}
	return bad()
}
