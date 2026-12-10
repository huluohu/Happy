package core

import (
	"crypto/sha256"
	"time"

	"happy.local/happy/internal/autoddnsmodel"
)

// autoDDSchedulePreview is a private, point-in-time description, not an
// approval. No scheduler or transport can consume it as authority.
type autoDDSchedulePreview struct {
	firstFuture      time.Time
	observed         time.Time
	policyDigest     [32]byte
	slot             int
	version, applied uint64
	until            time.Time
}

func (g *Gateway) previewAutoDDNSRearm(p Principal, id, instance string, revision uint64) (autoDDSchedulePreview, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.previewAutoDDNSRearmLocked(p, id, instance, revision, g.now().UTC(), true)
}

func (g *Gateway) previewAutoDDNSRearmLocked(p Principal, id, instance string, revision uint64, now time.Time, needFirst bool) (autoDDSchedulePreview, error) {
	empty := autoDDSchedulePreview{}
	if err := g.autoDNSPasswordOwnerLocked(p); err != nil {
		return empty, err
	}
	if !autoHex(id, 48) || !autoHex(instance, 48) || revision == 0 || revision > autoddnsmodel.MaxCounter ||
		g.state.Schema != autoDNSSchema || g.state.AutoDNS == nil {
		return empty, fail("auto_preview_unavailable")
	}
	view, err := decodeAutoDomain(g.state.AutoDNS)
	if err != nil {
		return empty, err
	}
	lastObserved, _ := autoddnsmodel.ParseUTC(view.header.LastObservedClock)
	if now.Before(lastObserved) {
		return empty, autoddnsmodel.ErrClockRollback
	}
	var selected *autoDNSPolicy
	slot := -1
	for i, q := range view.policies {
		if q != nil && q.ID == id && q.InstanceID == instance && q.Revision == revision && q.Actor == p.Actor {
			selected = q
			slot = i
			break
		}
	}
	if selected == nil || selected.Condition != "needs_rearm" ||
		selected.Counters.RunsTotal >= selected.Counters.RunBudget ||
		selected.Counters.WritesTotal >= selected.Counters.WriteBudget {
		return empty, fail("auto_preview_unavailable")
	}
	pinned := selected.Target
	var matched bool
	for _, s := range g.state.Services {
		c := s.CloudflareDNS
		if s.Name != selected.Service || c == nil || !s.Enabled {
			continue
		}
		matched = pinned == (autoddnsmodel.TargetEvidence{
			Provider: c.Provider, CredentialRef: c.CredentialRef, ZoneID: c.ZoneID, RecordID: c.RecordID,
			RecordName: c.RecordName, RecordType: c.RecordType, ConfigDigest: digest(s),
		})
		break
	}
	if !matched {
		return empty, fail("auto_preview_unavailable")
	}
	if g.cloudflareDNSUnresolvedLocked(pinned.ZoneID, pinned.RecordID) {
		return empty, fail("cloudflare_dns_unknown_fenced")
	}
	anchor, _ := autoddnsmodel.ParseUTC(selected.AnchorUTC)
	until, _ := autoddnsmodel.ParseUTC(selected.Until)
	if now.Before(anchor) || !now.Before(until) || !now.Before(p.authority.expires) {
		return empty, fail("auto_preview_unavailable")
	}
	// Skip elapsed and exact-current grid points, including after a restart.
	// The interval and seven-day horizon have already been codec-validated.
	preview := autoDDSchedulePreview{observed: now, policyDigest: sha256.Sum256(g.state.AutoDNS.Policies[slot]), slot: slot, version: g.state.Version, applied: g.state.AppliedVersion, until: until}
	if !needFirst {
		return preview, nil
	}
	consumed, _ := autoddnsmodel.ParseUTC(selected.Counters.LastConsumedDueUTC)
	next, e := autoddnsmodel.NextDue(anchor, now, consumed, until, selected.IntervalSeconds)
	if e != nil || !next.Before(p.authority.expires) {
		return empty, fail("auto_preview_unavailable")
	}
	preview.firstFuture = next
	return preview, nil
}
