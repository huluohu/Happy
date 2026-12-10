package core

import (
	"time"
)

// autoDNSRearmReview and lease are process-local pointers owned by one
// Gateway and one issued owner session. They cannot rearm a cold instance.
// Neither token alone grants provider I/O or reserves an execution slot.
type autoDNSRearmReview struct{ occupied byte } // opaque, non-zero-size identity only
type autoDNSRearmPending struct {
	token        *autoDNSRearmReview
	authority    *principalAuthority
	id, instance string
	revision     uint64
	preview      autoDDSchedulePreview
}
type autoDNSRearmLease struct {
	review       autoDNSRearmPending
	lastObserved time.Time
}

func (g *Gateway) prepareAutoDDNSRearm(p Principal, id, instance string, revision uint64) (*autoDNSRearmReview, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now().UTC()
	preview, err := g.previewAutoDDNSRearmLocked(p, id, instance, revision, now, true)
	if err != nil {
		return nil, err
	}
	if old := g.autoDNSRearmLeases[preview.slot]; old != nil {
		a := old.review.authority
		if g.sessionAuthorities[a.id] == a && g.activeIssuedAuthorityLocked(a) &&
			sameAutoDNSRearmPin(old.review.preview, preview) && now.Before(old.review.preview.until) {
			return nil, fail("auto_rearm_unavailable")
		}
		g.autoDNSRearmLeases[preview.slot] = nil
	}

	r := &autoDNSRearmReview{occupied: 1}
	g.autoDNSRearmReviews[preview.slot] = &autoDNSRearmPending{r, p.authority, id, instance, revision, preview}
	return r, nil
}

func (g *Gateway) confirmAutoDDNSRearm(p Principal, token *autoDNSRearmReview) (time.Time, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.autoDNSPasswordOwnerLocked(p); e != nil {
		return time.Time{}, e
	}
	if token == nil {
		return time.Time{}, fail("auto_rearm_unavailable")
	}
	slot := -1
	for i, pending := range g.autoDNSRearmReviews {
		if pending != nil && pending.token == token && pending.authority == p.authority {
			slot = i
			break
		}
	}
	if slot < 0 {
		return time.Time{}, fail("auto_rearm_unavailable")
	}
	r := g.autoDNSRearmReviews[slot]
	g.autoDNSRearmReviews[slot] = nil
	now := g.now().UTC()
	preview, err := g.previewAutoDDNSRearmLocked(p, r.id, r.instance, r.revision, now, true)
	if err != nil {
		return time.Time{}, err
	}
	if now.Before(r.preview.observed) || !sameAutoDNSRearmPreview(preview, r.preview) || g.autoDNSRearmLeases[slot] != nil {
		return time.Time{}, fail("auto_rearm_unavailable")
	}
	if err = g.commitAutoClockObservationLocked(now); err != nil {
		return time.Time{}, err
	}
	// Receipt loss fences the writer. Even a known successful local save cannot
	// establish authority if time or session changed while waiting for its ACK.
	after := g.now().UTC()
	current, err := g.previewAutoDDNSRearmLocked(p, r.id, r.instance, r.revision, after, true)
	if err != nil {
		return time.Time{}, err
	}
	if after.Before(now) || !sameAutoDNSRearmPreview(current, preview) {
		return time.Time{}, fail("auto_rearm_unavailable")
	}
	g.autoDNSRearmLeases[slot] = &autoDNSRearmLease{review: *r, lastObserved: after}
	return current.firstFuture, nil
}

func sameAutoDNSRearmPreview(a, b autoDDSchedulePreview) bool {
	return sameAutoDNSRearmPin(a, b) && a.firstFuture.Equal(b.firstFuture)
}

func sameAutoDNSRearmPin(a, b autoDDSchedulePreview) bool {
	return a.slot == b.slot && a.policyDigest == b.policyDigest && a.version == b.version && a.applied == b.applied
}

// checkAutoDDNSRearm inspects an approved upcoming slot, not due admission.
// Clock high-water and run reservation must be committed atomically by any
// future actual scheduler, before making network calls. Do not use this as a
// scheduler turn or expose it as durable enablement.
func (g *Gateway) checkAutoDDNSRearm(p Principal, id string) (time.Time, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.autoDNSPasswordOwnerLocked(p); e != nil {
		return time.Time{}, e
	}
	for i, lease := range g.autoDNSRearmLeases {
		if lease == nil || lease.review.authority != p.authority || lease.review.id != id {
			continue
		}
		now := g.now().UTC()
		r := lease.review
		current, err := g.previewAutoDDNSRearmLocked(p, id, r.instance, r.revision, now, false)
		if err != nil || now.Before(lease.lastObserved) || !sameAutoDNSRearmPin(current, r.preview) {
			g.autoDNSRearmLeases[i] = nil
			if err != nil {
				return time.Time{}, err
			}
			return time.Time{}, fail("auto_rearm_unavailable")
		}
		lease.lastObserved = now
		return r.preview.firstFuture, nil
	}
	return time.Time{}, fail("auto_rearm_unavailable")
}
