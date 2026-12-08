package core

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

type FrontendGrantExtensionReview struct {
	Token             string    `json:"token"`
	Current           time.Time `json:"current"`
	Proposed          time.Time `json:"proposed"`
	ConfirmationUntil time.Time `json:"confirmationUntil"`
	ActiveLeaf        string    `json:"activeLeafSHA256"`
}

type composePairGrantExtensionDraft struct {
	review                  FrontendGrantExtensionReview
	binding, actor, session string
	owner                   *principalAuthority
	revision, stateVersion  uint64
}

func parseGrantExtension(s string) (time.Time, bool) {
	at, err := time.Parse(time.RFC3339Nano, s)
	return at, err == nil && !at.IsZero() && at.UTC().Format(time.RFC3339Nano) == s
}

func renewalGrantExtension(floor time.Time, raw string) (time.Time, bool) {
	at, ok := parseGrantExtension(raw)
	return at, ok && !floor.IsZero() && at.After(floor)
}

// A local order deadline does not authorize a receiver. Conversely, a
// changed receiver must not discard an already reviewed local deadline.
func (r *frontendPairRenewalDisk) localGrantExtension(local string) string {
	if r == nil || r.GrantExtension == "" {
		return ""
	}
	if r.GrantScope == local || r.GrantScope == "" && r.Binding == local {
		return r.GrantExtension
	}
	return ""
}

// Load the mutable authorization decision separately. The initial plan bytes,
// their hash, all order IDs and the authenticated predecessor journals are fixed.
func (g *Gateway) restoreComposePairGrantExtensionLocked(n *nativeSharedTLS) {
	ext := g.state.FrontendPairRenewal.localGrantExtension(n.pairControlBinding(nil))
	if ext == "" {
		return
	}
	at, ok := renewalGrantExtension(n.paired.grantExpires, ext)
	if !ok {
		n.control.uncertain = true
		return
	}
	n.paired.grantExpires = at
}

func (g *Gateway) canExtendComposePairGrantLocked(n *nativeSharedTLS, v *FrontendPairRenewalStatus) bool {
	return g.composePair != nil && !g.composePair.unknown && n.privateIssuer != nil &&
		v.GrantExpires != nil && !v.Enabled && v.Phase == "paused" &&
		n.control.done == nil && !n.paired.finished && !g.closed
}

func (g *Gateway) extendComposePairGrantLocked(p Principal, in FrontendPairRenewalCommand) (*FrontendPairRenewalStatus, error) {
	current, n, c := g.pairRenewalStatusLocked(), g.nativeSharedTLS, g.composePair
	if current == nil || !current.GrantExtendable || in.Revision == nil || *in.Revision != current.Revision ||
		in.Binding != current.Binding || current.Revision >= pairRenewalMaxRevision ||
		in.ConfirmMapping || in.ConfirmHandoff || !n.pinnedRules(g) || !n.paired.unchanged(n.ctx) {
		return nil, fail("config_conflict")
	}
	// Require the currently served TLS material to remain usable. Authorizing
	// more time must not sign for an unresolved change to the active leaf.
	leaf := n.sites[n.pairApex].tls
	leaf.mu.RLock()
	expiry, source, last, id := leaf.expiry, leaf.source, leaf.last, leaf.leaf
	leaf.mu.RUnlock()
	raw, e := readLocalPrivateInput(source, 96<<10)
	ok := e == nil && sha256.Sum256(raw) == last && hex.EncodeToString(id[:]) == current.ActiveLeafSHA256
	clear(raw)
	now := g.now()
	if !ok || !now.Before(expiry) {
		return nil, fail("config_conflict")
	}
	switch in.Action {
	case "extend-preview":
		if in.Confirm || in.Review != "" {
			return nil, fail("invalid_input")
		}
		at, ok := composePairGrantExpiry(now, in.RenewalDays)
		if !ok || at == nil || !at.After(*current.GrantExpires) {
			return nil, fail("invalid_input")
		}
		review := FrontendGrantExtensionReview{Token: NewID(), Current: *current.GrantExpires, Proposed: *at, ConfirmationUntil: now.Add(3 * time.Minute), ActiveLeaf: current.ActiveLeafSHA256}
		c.grantDraft = &composePairGrantExtensionDraft{review: review, binding: current.Binding, actor: p.Actor, session: p.Session, owner: p.authority, revision: current.Revision, stateVersion: g.state.Version}
		current.GrantReview = &review
		return current, nil
	case "extend-confirm", "extend-cancel":
		d := c.grantDraft
		if in.RenewalDays != 0 || d == nil || !frontendHex(in.Review, 24) || in.Review != d.review.Token || d.owner != p.authority ||
			d.actor != p.Actor || d.session != p.Session || d.binding != current.Binding || d.revision != current.Revision ||
			d.stateVersion != g.state.Version || !d.review.Current.Equal(*current.GrantExpires) || d.review.ActiveLeaf != current.ActiveLeafSHA256 ||
			!now.Before(d.review.ConfirmationUntil) || !d.review.Proposed.After(now) {
			return nil, fail("approval_binding")
		}
		if in.Confirm != (in.Action == "extend-confirm") {
			return nil, fail("confirmation_required")
		}
		c.grantDraft = nil
		if in.Action == "extend-cancel" {
			return current, nil
		}
		row := &frontendPairRenewalDisk{Binding: current.Binding, Revision: current.Revision + 1, GrantExtension: d.review.Proposed.UTC().Format(time.RFC3339Nano), GrantScope: n.pairControlBinding(nil)}
		if prior := g.state.FrontendPairRenewal; prior != nil && prior.Binding == current.Binding {
			row.ComposeMapping, row.HandoffRevoked = prior.ComposeMapping, prior.HandoffRevoked
		}
		next := g.state
		next.Schema = max(next.Schema, 5)
		next.FrontendPairRenewal = row
		if e := g.writer.Save(next); e != nil {
			n.control.uncertain = true
			return nil, fail("outcome_unknown")
		}
		g.state.Schema, g.state.FrontendPairRenewal = next.Schema, row
		n.paired.grantExpires = d.review.Proposed
		// The saved decision is deliberately paused. Only the separate enable
		// approval can start the worker with this authorization.
		return g.pairRenewalStatusLocked(), nil
	default:
		return nil, fail("invalid_input")
	}
}
