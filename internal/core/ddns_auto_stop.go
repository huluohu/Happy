package core

import (
	"encoding/json"

	"happy.local/happy/internal/autoddnsmodel"
)

// retireAutoDDNSRearm is a private remove-only transaction, not a worker stop
// or an API. It can retire only an exact inactive policy for the current
// issued local-password owner. An active run needs separate cancellation and
// outcome reconciliation. No provider operation, authority, or receipt is issued.
func (g *Gateway) retireAutoDDNSRearm(p Principal, id, instance string, revision uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.autoDNSPasswordOwnerLocked(p); err != nil {
		return err
	}
	if !autoHex(id, 48) || !autoHex(instance, 48) || revision == 0 || revision > autoddnsmodel.MaxCounter ||
		g.state.Schema != autoDNSSchema || g.state.AutoDNS == nil || g.writer == nil {
		return fail("auto_stop_unavailable")
	}
	view, err := decodeAutoDomain(g.state.AutoDNS)
	if err != nil {
		return err
	}
	for i, policy := range view.policies {
		if policy == nil || policy.ID != id || policy.InstanceID != instance || policy.Revision != revision || policy.Actor != p.Actor {
			continue
		}
		for _, active := range view.active {
			if active.PolicyID == id {
				return fail("auto_stop_unavailable")
			}
		}
		if policy.Condition == "disabled" {
			g.autoDNSRearmReviews[i], g.autoDNSRearmLeases[i] = nil, nil
			return nil // Exact committed duplicate; no new write or outcome.
		}
		if policy.Condition != "needs_rearm" || view.header.Version == autoddnsmodel.MaxCounter {
			return fail("auto_stop_unavailable")
		}
		stamp := g.now().UTC().Format("2006-01-02T15:04:05.000000000Z")
		sample, err := autoddnsmodel.ParseUTC(stamp)
		if err != nil {
			return err
		}
		header := view.header
		prior, _ := autoddnsmodel.ParseUTC(header.LastObservedClock)
		// A rollback must prevent gaining authority, not prevent discarding it.
		if sample.After(prior) {
			header.LastObservedClock = stamp
		}
		header.Version++
		disabled := *policy
		disabled.Condition, disabled.Code = "disabled", "auto_disabled"
		replacement := *g.state.AutoDNS
		replacement.Policies = append([]json.RawMessage(nil), replacement.Policies...)
		replacement.Policies[i], err = autoEncodeMeta("policy", disabled, autoPolicySlotBytes)
		if err != nil {
			return err
		}
		replacement.Header, err = autoEncodeMeta("header", header, autoHeaderSlotBytes)
		if err != nil {
			return err
		}
		_, err = g.commitAutoReplacementLocked(&replacement)
		if err == nil || g.state.WriteBlocked {
			g.autoDNSRearmReviews[i], g.autoDNSRearmLeases[i] = nil, nil
		}
		return err
	}
	return fail("auto_stop_unavailable")
}
