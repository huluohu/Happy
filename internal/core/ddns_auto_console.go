package core

import (
	"context"
	"encoding/json"
	"time"

	"happy.local/happy/internal/autoddnsmodel"
	"happy.local/happy/internal/publicipdiscovery"
)

type DDNSCheckReview struct {
	ID      string `json:"id"`
	Service string `json:"service"`
	Name    string `json:"recordName"`
	Type    string `json:"recordType"`
	DueUTC  string `json:"dueUTC"`
}
type DDNSCheckStatus struct {
	Service       string `json:"service"`
	State         string `json:"state"`
	DueUTC        string `json:"dueUTC"`
	CompletedUTC  string `json:"completedUTC"`
	Address       string `json:"address"`
	RecordContent string `json:"recordContent"`
	ScheduleID    string `json:"scheduleId"`
}
type ddnsCheckConsoleReview struct {
	public           DDNSCheckReview
	authority        *principalAuthority
	target           autoddnsmodel.TargetEvidence
	version, applied uint64
	made, due        time.Time
	reuse            string
	credential       string
}
type ddnsCheckConsoleTimer struct {
	checkName  string
	due        time.Time
	timer      *time.Timer
	authority  *principalAuthority
	review     *ddnsCheckConsoleReview
	lease      *autoDNSRearmLease
	policySlot int
	policyID   string
}

func (g *Gateway) CheckDDNSConsoleOwner(p Principal) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.autoDNSPasswordOwnerLocked(p)
}
func (g *Gateway) ddnsConsoleTargetLocked(service string) (autoddnsmodel.TargetEvidence, bool) {
	for _, s := range g.state.Services {
		c := s.CloudflareDNS
		if s.Name == service && s.Enabled && c != nil && c.Provider == "cloudflare-v1" {
			return autoddnsmodel.TargetEvidence{Provider: c.Provider, CredentialRef: c.CredentialRef, ZoneID: c.ZoneID, RecordID: c.RecordID, RecordName: c.RecordName, RecordType: c.RecordType, ConfigDigest: digest(s)}, true
		}
	}
	return autoddnsmodel.TargetEvidence{}, false
}

// Prepare only displays a single exact future read. It doesn't mutate durable
// state or contact discovery/the provider. A second exact confirmation is
// required before any timer exists.
func (g *Gateway) PrepareDDNSCheck(p Principal, service string) (DDNSCheckReview, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.autoDNSPasswordOwnerLocked(p); err != nil {
		return DDNSCheckReview{}, err
	}
	target, ok := g.ddnsConsoleTargetLocked(service)
	if !ok || g.cloudflareDNS == nil || g.cloudflareDNSUnresolvedLocked(target.ZoneID, target.RecordID) {
		return DDNSCheckReview{}, fail("auto_check_unavailable")
	}
	g.releaseStaleQueuedDDNSCheckLocked()
	if g.autoDNSConsoleTimer != nil {
		return DDNSCheckReview{}, fail("auto_check_busy")
	}
	_, credential, e := g.cloudflareDNS.credentials.resolveCloudflareDNSCredential(context.Background(), target.CredentialRef, target.ZoneID)
	if e != nil {
		return DDNSCheckReview{}, fail("auto_check_unavailable")
	}
	now := g.now().UTC()
	due := now.Add(5 * time.Minute).Truncate(time.Second)
	reuse := ""
	if g.state.AutoDNS != nil {
		v, err := decodeAutoDomain(g.state.AutoDNS)
		if err != nil {
			return DDNSCheckReview{}, err
		}
		last, _ := autoddnsmodel.ParseUTC(v.header.LastObservedClock)
		if now.Before(last) {
			return DDNSCheckReview{}, autoddnsmodel.ErrClockRollback
		}
		for _, q := range v.policies {
			if q == nil || q.Actor != p.Actor || q.Service != service || q.Target != target || q.Condition != "needs_rearm" || q.Counters.RunsTotal >= q.Counters.RunBudget {
				continue
			}
			pv, e := g.previewAutoDDNSRearmLocked(p, q.ID, q.InstanceID, q.Revision, now, true)
			if e == nil {
				reuse = q.ID
				due = pv.firstFuture
				break
			}
		}
	}
	if !due.Before(p.authority.expires) {
		return DDNSCheckReview{}, fail("auto_check_unavailable")
	}
	out := DDNSCheckReview{ID: NewID(), Service: service, Name: target.RecordName, Type: target.RecordType, DueUTC: due.Format(autoDDNSUTCLayout)}
	g.autoDNSConsoleReview = &ddnsCheckConsoleReview{public: out, authority: p.authority, target: target, version: g.state.Version, applied: g.state.AppliedVersion, made: now, due: due, reuse: reuse, credential: credential}
	return out, nil
}

// Release only queued work whose reviewed binding is no longer current.
// The exact lease is removed under the same lock as reservation, so an
// already-dispatched check retains its timer and outcome accounting.
func (g *Gateway) releaseStaleQueuedDDNSCheckLocked() {
	work := g.autoDNSConsoleTimer
	if work == nil || work.lease == nil || g.autoDNSRearmLeases[work.policySlot] != work.lease {
		return
	}
	target, ok := g.ddnsConsoleTargetLocked(work.checkName)
	if ok && target == work.review.target && g.state.Version == work.review.version &&
		g.state.AppliedVersion == work.review.applied && g.activeIssuedAuthorityLocked(work.authority) {
		return
	}
	g.autoDNSRearmLeases[work.policySlot] = nil
	g.autoDNSConsoleTimer = nil
	g.autoDNSConsoleFailed = work
	work.timer.Stop() // The lease, not Stop's return value, fences the callback.
}

// This is a local custody lookup only; it never contacts a provider.
func (g *Gateway) ddnsConsoleCredentialCurrentLocked(review *ddnsCheckConsoleReview) bool {
	if g.cloudflareDNS == nil || review.credential == "" {
		return false
	}
	_, incarnation, e := g.cloudflareDNS.credentials.resolveCloudflareDNSCredential(context.Background(), review.target.CredentialRef, review.target.ZoneID)
	return e == nil && incarnation == review.credential
}

// EnableDDNSCheck admits a one-shot observation. No caller can vary the
// provider credentials, target or due time from the immediately shown plan.
func (g *Gateway) EnableDDNSCheck(p Principal, id, confirm string) (DDNSCheckStatus, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	no := func() (DDNSCheckStatus, error) { return DDNSCheckStatus{}, fail("auto_check_unavailable") }
	if err := g.autoDNSPasswordOwnerLocked(p); err != nil {
		return DDNSCheckStatus{}, err
	}
	review := g.autoDNSConsoleReview
	if review == nil || review.authority != p.authority || !autoHex(id, 48) || confirm != id || review.public.ID != id || g.autoDNSConsoleTimer != nil {
		return no()
	}
	g.autoDNSConsoleReview = nil
	now := g.now().UTC()
	if now.Before(review.made) || !now.Before(review.made.Add(time.Minute)) || g.state.Version != review.version || g.state.AppliedVersion != review.applied || g.cloudflareDNS == nil {
		return no()
	}
	service := review.public.Service
	target, ok := g.ddnsConsoleTargetLocked(service)
	if !ok || target != review.target || g.cloudflareDNSUnresolvedLocked(target.ZoneID, target.RecordID) || !g.ddnsConsoleCredentialCurrentLocked(review) {
		return no()
	}
	stamp := now.Format(autoDDNSUTCLayout)
	var a *privateAutoDNS
	var e error
	entry := -1
	if g.state.AutoDNS == nil {
		a, e = emptyDDNSConsoleDomain(stamp)
		if e != nil {
			return DDNSCheckStatus{}, e
		}
		entry = 0
	} else {
		cv, e := decodeAutoDomain(g.state.AutoDNS)
		if e != nil {
			return DDNSCheckStatus{}, e
		}
		last, _ := autoddnsmodel.ParseUTC(cv.header.LastObservedClock)
		if now.Before(last) || cv.header.Version == autoddnsmodel.MaxCounter {
			return no()
		}
		if review.reuse != "" {
			for j, policy := range cv.policies {
				if policy == nil || policy.ID != review.reuse {
					continue
				}
				preview, e := g.previewAutoDDNSRearmLocked(p, policy.ID, policy.InstanceID, policy.Revision, now, true)
				if e != nil || !preview.firstFuture.Equal(review.due) {
					return no()
				}
				if e = g.commitAutoClockObservationLocked(now); e != nil {
					return DDNSCheckStatus{}, e
				}
				return g.armDDNSConsoleCheckLocked(p, review, *policy, j, now)
			}
			return no()
		}
		for j, policy := range cv.policies {
			if policy == nil && entry < 0 {
				entry = j
			}
		}
		if entry < 0 {
			return DDNSCheckStatus{}, fail("auto_check_capacity")
		}
		n := *g.state.AutoDNS
		n.Policies = append([]json.RawMessage(nil), n.Policies...)
		cv.header.Version++
		cv.header.LastObservedClock = stamp
		n.Header, e = autoEncodeMeta("header", cv.header, autoHeaderSlotBytes)
		if e != nil {
			return DDNSCheckStatus{}, e
		}
		a = &n
	}
	// One target, one slot, no write budget can be spent by the observer.
	// The durable policy deliberately remains inert across restart.
	anchor := review.due.Add(-5 * time.Minute).Format(autoDDNSUTCLayout)
	source := "ipify-ipv4-v1"
	if target.RecordType == "AAAA" {
		source = "ipify-ipv6-v1"
	}
	q := autoDNSPolicy{ID: NewID(), InstanceID: NewID(), Revision: 1, Name: "Read-only DDNS check", Actor: p.Actor, Service: service, Target: target,
		Source: source, IntervalSeconds: 300, AnchorUTC: anchor, Until: review.due.Add(6 * 24 * time.Hour).Format(autoDDNSUTCLayout),
		Condition: "needs_rearm", Code: "auto_needs_rearm", Counters: autoDNSCounters{RunBudget: 32, WriteBudget: 1, LastConsumedDueUTC: anchor, LastObservedClock: stamp}}
	a.Policies[entry], e = autoEncodeMeta("policy", q, autoPolicySlotBytes)
	if e != nil {
		return DDNSCheckStatus{}, e
	}
	if _, e = g.commitAutoReplacementLocked(a); e != nil {
		return DDNSCheckStatus{}, e
	}
	return g.armDDNSConsoleCheckLocked(p, review, q, entry, now)
}

func (g *Gateway) armDDNSConsoleCheckLocked(p Principal, review *ddnsCheckConsoleReview, q autoDNSPolicy, entry int, now time.Time) (DDNSCheckStatus, error) {
	service := review.public.Service
	if !g.ddnsConsoleCredentialCurrentLocked(review) {
		return DDNSCheckStatus{}, fail("auto_check_unavailable")
	}
	// Persistence and local custody can take time. Recheck the reviewed
	// window before creating any authority to dispatch against the old plan.
	after := g.now().UTC()
	if after.Before(now) || !after.Before(review.made.Add(time.Minute)) {
		return DDNSCheckStatus{}, fail("auto_check_unavailable")
	}
	pv, e := g.previewAutoDDNSRearmLocked(p, q.ID, q.InstanceID, q.Revision, after, true)
	if e != nil || !pv.firstFuture.Equal(review.due) {
		return DDNSCheckStatus{}, fail("auto_check_unavailable")
	}
	l := autoDNSRearmPending{authority: p.authority, id: q.ID, instance: q.InstanceID, revision: q.Revision, preview: pv}
	expected := &autoDNSRearmLease{review: l, lastObserved: after}
	g.autoDNSRearmLeases[entry] = expected
	work := &ddnsCheckConsoleTimer{checkName: service, due: review.due, authority: p.authority, review: review, lease: expected, policySlot: entry, policyID: q.ID}
	g.autoDNSConsoleTimer = work
	if cancelled := g.autoDNSConsoleCancelled; cancelled != nil && cancelled.authority.actor == p.Actor && cancelled.checkName == service {
		g.autoDNSConsoleCancelled = nil
	}
	fixture := g.autoDNSConsoleTestSource
	timerFactory := time.AfterFunc
	if g.autoDNSConsoleTestTimer != nil {
		timerFactory = g.autoDNSConsoleTestTimer
	}
	work.timer = timerFactory(review.due.Sub(after), func() {
		var failed bool
		defer func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			if g.autoDNSConsoleTimer == work {
				g.autoDNSConsoleTimer = nil
				if lease := g.autoDNSRearmLeases[work.policySlot]; lease == expected {
					g.autoDNSRearmLeases[work.policySlot] = nil
				}
				if failed {
					g.autoDNSConsoleFailed = work
				}
			}
		}()
		token, err := g.reserveAutoDDNSDueExact(p, q.ID, expected)
		if err != nil || token == nil {
			failed = true
			return
		}
		if fixture != nil {
			failed = g.observeAutoDDNSReserved(context.Background(), p, token, fixture) != nil
			return
		}
		source := publicipdiscovery.New()
		defer source.Close()
		failed = g.observeAutoDDNSReserved(context.Background(), p, token, source) != nil
	})
	return DDNSCheckStatus{Service: service, State: "scheduled_read_only", DueUTC: review.public.DueUTC, ScheduleID: review.public.ID}, nil
}

func (g *Gateway) DDNSReadOnlyStatus(p Principal, service string) (DDNSCheckStatus, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.autoDNSPasswordOwnerLocked(p); err != nil {
		return DDNSCheckStatus{}, err
	}
	target, ok := g.ddnsConsoleTargetLocked(service)
	if !ok {
		return DDNSCheckStatus{}, fail("auto_check_unavailable")
	}
	if active := g.autoDNSConsoleTimer; active != nil && active.checkName == service && active.authority.actor == p.Actor {
		state := "scheduled_read_only"
		if active.review.target != target || g.state.Version != active.review.version || g.state.AppliedVersion != active.review.applied || !g.activeIssuedAuthorityLocked(active.authority) {
			state = "interrupted"
		}
		scheduleID := ""
		lease := g.autoDNSRearmLeases[active.policySlot]
		if state == "scheduled_read_only" {
			if lease == nil || lease.review.id != active.policyID {
				state = "reading_read_only"
			} else if !g.now().UTC().Before(active.due.Add(autoDDNSFirstWindow)) {
				// The callback might not have obtained the lock yet. The
				// admission window is nevertheless closed, so no cancel ID.
				state = "expired_before_read"
			} else if lease == active.lease && !g.ddnsConsoleCredentialCurrentLocked(active.review) {
				state = "interrupted"
			} else if p.authority == active.authority {
				scheduleID = active.review.public.ID
			}
		}
		return DDNSCheckStatus{Service: service, State: state, DueUTC: active.due.Format(autoDDNSUTCLayout), ScheduleID: scheduleID}, nil
	}
	if g.state.AutoDNS == nil {
		return DDNSCheckStatus{Service: service, State: "idle"}, nil
	}
	view, e := decodeAutoDomain(g.state.AutoDNS)
	if e != nil {
		return DDNSCheckStatus{}, e
	}
	var latest autoddnsmodel.RunEvidence
	for _, r := range view.known {
		if r.Actor == p.Actor && r.Service == service && r.Target == target && r.DueAt > latest.DueAt {
			latest = r
		}
	}
	state := "idle"
	due := ""
	switch latest.Code {
	case "auto_noop":
		state = "matches"
	case "auto_write_requires_review":
		state = "manual_review_required"
	case "interrupted", "clock_rollback", "cancelled":
		state = "interrupted"
	case "provider_read_unavailable", "discovery_unavailable":
		state = "read_failed"
	}
	if latest.ID != "" {
		due = latest.DueAt
	}
	if canceled := g.autoDNSConsoleCancelled; canceled != nil && canceled.checkName == service && canceled.authority.actor == p.Actor && canceled.review.target == target && canceled.review.public.DueUTC > due {
		return DDNSCheckStatus{Service: service, State: "cancelled_before_read", DueUTC: canceled.review.public.DueUTC}, nil
	}
	if failed := g.autoDNSConsoleFailed; failed != nil && failed.checkName == service && failed.authority.actor == p.Actor && failed.review.target == target && failed.review.public.DueUTC > due {
		return DDNSCheckStatus{Service: service, State: "interrupted", DueUTC: failed.review.public.DueUTC}, nil
	}
	out := DDNSCheckStatus{Service: service, State: state, DueUTC: due}
	if state == "matches" || state == "manual_review_required" {
		if latest.Observation == nil || latest.Before == nil || latest.FinishedAt == nil {
			return DDNSCheckStatus{}, fail("auto_check_unavailable")
		}
		// Report the persisted comparison as historical, never a live provider value.
		out.CompletedUTC = *latest.FinishedAt
		out.Address = latest.Observation.Address
		out.RecordContent = *latest.Before
	}
	return out, nil
}

func emptyDDNSConsoleDomain(stamp string) (*privateAutoDNS, error) {
	h, e := autoEncodeMeta("header", autoDNSHeader{Version: 1, LastObservedClock: stamp}, autoHeaderSlotBytes)
	if e != nil {
		return nil, e
	}
	p, e := autoEncodeMeta("policy", nil, autoPolicySlotBytes)
	if e != nil {
		return nil, e
	}
	s, e := autoEncodeMeta("summary", nil, autoSummarySlotBytes)
	if e != nil {
		return nil, e
	}
	c, e := autoEncodeMeta("control", nil, autoControlSlotBytes)
	if e != nil {
		return nil, e
	}
	r, e := autoddnsmodel.EncodeRunSlot(nil)
	if e != nil {
		return nil, e
	}
	f, e := autoddnsmodel.EncodeFenceSlot(nil)
	if e != nil {
		return nil, e
	}
	copies := func(n int, x json.RawMessage) []json.RawMessage {
		a := make([]json.RawMessage, n)
		for i := range a {
			a[i] = x
		}
		return a
	}
	return &privateAutoDNS{Format: 1, Header: h, Policies: copies(8, p), Runs: copies(258, r), Fences: copies(128, f), Summaries: copies(8, s), ControlReceipts: copies(64, c)}, nil
}
