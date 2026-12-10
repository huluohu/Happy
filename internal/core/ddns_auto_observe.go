package core

import (
	"context"
	"encoding/json"
	"reflect"
	"time"

	"happy.local/happy/internal/autoddnsmodel"
	"happy.local/happy/internal/ddnscloudflare"
	"happy.local/happy/internal/publicipdiscovery"
)

type autoDNSDiscoveryReader interface {
	Read(context.Context, publicipdiscovery.Family) (publicipdiscovery.Observation, error)
}

// observeAutoDDNSReserved performs only address and record reads. A differing
// result is not authority to mutate DNS. Until provider CAS is available (or an
// operator explicitly approves the independent manual flow), this slice must
// never call Update or interpret a GET as a mutation receipt.
func (g *Gateway) observeAutoDDNSReserved(ctx context.Context, p Principal, t *autoDDNSReservedRun, discover autoDNSDiscoveryReader) error {
	if ctx == nil || ctx.Err() != nil || t == nil || discover == nil {
		return fail("auto_read_unavailable")
	}
	g.mu.Lock()
	if e := g.autoDNSPasswordOwnerLocked(p); e != nil {
		g.mu.Unlock()
		return e
	}
	if t.authority != p.authority {
		g.mu.Unlock()
		return fail("auto_read_unavailable")
	}
	i := -1
	for j, it := range g.autoDNSReservedCandidates {
		if it == t {
			i = j
			break
		}
	}
	if i < 0 {
		g.mu.Unlock()
		return fail("auto_read_unavailable")
	}
	g.autoDNSReservedCandidates[i] = nil
	r := t.run
	a := g.cloudflareDNS
	if a == nil || len(a.reads) >= 2 || !g.autoDNSReservedLiveLocked(p, t) {
		g.mu.Unlock()
		return fail("auto_read_unavailable")
	}
	h, inc, e := a.credentials.resolveCloudflareDNSCredential(ctx, r.Target.CredentialRef, r.Target.ZoneID)
	if e != nil {
		g.mu.Unlock()
		return e
	}
	if e = g.commitAutoDNSReadEvidenceLocked(t, "observing", "running", "auto_observing", nil, nil); e != nil {
		g.mu.Unlock()
		return e
	}
	if !g.autoDNSReservedLiveLocked(p, t) {
		g.mu.Unlock()
		return fail("auto_read_unavailable")
	}
	now := g.now().UTC()
	due, _ := autoddnsmodel.ParseUTC(r.DueAt)
	deadline := due.Add(autoDDNSFirstWindow)
	if p.authority.expires.Before(deadline) {
		deadline = p.authority.expires
	}
	if t.until.Before(deadline) {
		deadline = t.until
	}
	remaining := deadline.Sub(now)
	if remaining <= 0 {
		g.mu.Unlock()
		return fail("auto_read_unavailable")
	}
	if remaining > 2*time.Second {
		remaining = 2 * time.Second
	}
	call, cancel := context.WithTimeout(ctx, remaining)
	reader := &cloudflareDNSRead{p, g.state.Version, cancel}
	a.reads[reader] = true
	a.workers.Add(1)
	g.mu.Unlock()
	defer a.workers.Done()
	defer cancel()
	defer func() { g.mu.Lock(); delete(a.reads, reader); g.mu.Unlock() }()
	family := publicipdiscovery.IPv4
	source := "ipify-ipv4-v1"
	if r.Target.RecordType == "AAAA" {
		family = publicipdiscovery.IPv6
		source = "ipify-ipv6-v1"
	}
	result, readErr := discover.Read(call, family)
	g.mu.Lock()
	if !g.autoDNSReservedLiveLocked(p, t) {
		g.mu.Unlock()
		return fail("auto_read_unavailable")
	}
	if call.Err() != nil || readErr != nil || result.Family != family || !publicipdiscovery.ValidateAddress(family, result.Address) {
		e = g.commitAutoDNSReadEvidenceLocked(t, "terminal", "failed", "discovery_unavailable", nil, nil)
		g.mu.Unlock()
		return e
	}
	observation := &autoddnsmodel.ObservationEvidence{Source: source, Family: string(family), Address: result.Address, ObservedAt: g.now().UTC().Format(autoDDNSUTCLayout)}
	_, currentInc, e := a.credentials.resolveCloudflareDNSCredential(call, r.Target.CredentialRef, r.Target.ZoneID)
	if e != nil || currentInc != inc {
		g.mu.Unlock()
		return fail("auto_read_unavailable")
	}
	g.mu.Unlock()
	target := ddnscloudflare.Record{ZoneID: r.Target.ZoneID, RecordID: r.Target.RecordID, Name: r.Target.RecordName, Type: r.Target.RecordType}
	snapshot, readErr := h.Read(call, target)
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.autoDNSReservedLiveLocked(p, t) {
		return fail("auto_read_unavailable")
	}
	if call.Err() != nil || readErr != nil || snapshot.Record != target || ddnscloudflare.ValidateContent(target, snapshot.Content) != nil {
		return g.commitAutoDNSReadEvidenceLocked(t, "terminal", "failed", "provider_read_unavailable", observation, nil)
	}
	_, currentInc, e = a.credentials.resolveCloudflareDNSCredential(call, r.Target.CredentialRef, r.Target.ZoneID)
	if e != nil || currentInc != inc {
		return fail("auto_read_unavailable")
	}
	if snapshot.Content == observation.Address {
		return g.commitAutoDNSReadEvidenceLocked(t, "terminal", "no_op", "auto_noop", observation, &snapshot.Content)
	}
	return g.commitAutoDNSReadEvidenceLocked(t, "terminal", "cancelled", "auto_write_requires_review", observation, &snapshot.Content)
}

// Caller holds mu. Hardware/identity change can cancel both inter-stage
// admission and settlement. State validation precludes competing manual
// unsettled operations for any target held by this active reservation.
func (g *Gateway) autoDNSReservedLiveLocked(p Principal, t *autoDDNSReservedRun) bool {
	if g.autoDNSPasswordOwnerLocked(p) != nil || g.state.Version != t.run.ConfigVersion || g.state.AppliedVersion != t.applied {
		return false
	}
	now := g.now().UTC()
	due, _ := autoddnsmodel.ParseUTC(t.run.DueAt)
	started, _ := autoddnsmodel.ParseUTC(t.run.StartedAt)
	if now.Before(started) || !now.Before(due.Add(autoDDNSFirstWindow)) || !now.Before(t.until) {
		return false
	}
	v, e := decodeAutoDomain(g.state.AutoDNS)
	if e != nil {
		return false
	}
	last, _ := autoddnsmodel.ParseUTC(v.header.LastObservedClock)
	if now.Before(last) {
		return false
	}
	active, ok := v.active[t.run.ID]
	if !ok || active.Phase != "reserved" && active.Phase != "observing" {
		return false
	}
	a := active
	a.Phase = t.run.Phase
	a.Code = t.run.Code
	if !reflect.DeepEqual(a, t.run) {
		return false
	}
	for _, s := range g.state.Services {
		if s.Name == t.run.Service && s.Enabled && s.CloudflareDNS != nil && digest(s) == t.run.Target.ConfigDigest {
			return true
		}
	}
	return false
}

// Caller holds the same lock that wrote the known durable reservation, and
// has not published its token. This can only settle a never-dispatched read.
func (g *Gateway) settleLateAutoDNSReadLeaseLocked(t *autoDDNSReservedRun, sample time.Time) error {
	if t == nil || g.state.WriteBlocked || g.state.Version != t.run.ConfigVersion || g.state.AppliedVersion != t.applied {
		return fail("auto_read_unavailable")
	}
	due, e := autoddnsmodel.ParseUTC(t.run.DueAt)
	if e != nil || sample.Before(due.Add(autoDDNSFirstWindow)) || !sample.Before(t.until) {
		return fail("auto_read_unavailable")
	}
	view, e := decodeAutoDomain(g.state.AutoDNS)
	if e != nil {
		return e
	}
	active, exists := view.active[t.run.ID]
	if !exists || active.Phase != "reserved" || !reflect.DeepEqual(active, t.run) {
		return fail("auto_read_unavailable")
	}
	return g.commitAutoDNSReadEvidenceAtLocked(t, "terminal", "cancelled", "interrupted", nil, nil, &sample)
}

func (g *Gateway) commitAutoDNSReadEvidenceLocked(t *autoDDNSReservedRun, phase, status, code string, observation *autoddnsmodel.ObservationEvidence, before *string) error {
	return g.commitAutoDNSReadEvidenceAtLocked(t, phase, status, code, observation, before, nil)
}

func (g *Gateway) commitAutoDNSReadEvidenceAtLocked(t *autoDDNSReservedRun, phase, status, code string, observation *autoddnsmodel.ObservationEvidence, before *string, sample *time.Time) error {
	view, e := decodeAutoDomain(g.state.AutoDNS)
	if e != nil {
		return e
	}
	r, ok := view.active[t.run.ID]
	if !ok || view.header.Version == autoddnsmodel.MaxCounter {
		return fail("auto_read_unavailable")
	}
	var now time.Time
	if sample == nil {
		now = g.now().UTC()
	} else {
		now = *sample
	}
	previous, _ := autoddnsmodel.ParseUTC(view.header.LastObservedClock)
	if now.Before(previous) {
		return autoddnsmodel.ErrClockRollback
	}
	stamp := now.Format(autoDDNSUTCLayout)
	active, policy := -1, -1
	for i := 256; i < len(view.runs); i++ {
		if view.runs[i] != nil && view.runs[i].ID == r.ID {
			active = i
			break
		}
	}
	for i, q := range view.policies {
		if q != nil && q.ID == r.PolicyID {
			policy = i
			break
		}
	}
	if active < 0 || policy < 0 {
		return fail("auto_read_unavailable")
	}
	q := *view.policies[policy]
	r.Phase, r.Status, r.Code, r.Observation, r.Before = phase, status, code, observation, before
	dest := active
	if phase == "terminal" {
		r.FinishedAt = &stamp
		if status == "no_op" {
			r.After = before
		}
		dest = -1
		for i := 32 * policy; i < 32*(policy+1); i++ {
			if view.runs[i] == nil {
				dest = i
				break
			}
		}
		if dest < 0 {
			return fail("auto_read_unavailable")
		}
	}
	q.Counters.LastObservedClock = stamp
	h := view.header
	h.Version++
	h.LastObservedClock = stamp
	n := *g.state.AutoDNS
	n.Policies = append([]json.RawMessage(nil), n.Policies...)
	n.Runs = append([]json.RawMessage(nil), n.Runs...)
	n.Header, e = autoEncodeMeta("header", h, autoHeaderSlotBytes)
	if e != nil {
		return e
	}
	n.Policies[policy], e = autoEncodeMeta("policy", q, autoPolicySlotBytes)
	if e != nil {
		return e
	}
	n.Runs[dest], e = autoddnsmodel.EncodeRunSlot(&r)
	if e != nil {
		return e
	}
	if dest != active {
		n.Runs[active], e = autoddnsmodel.EncodeRunSlot(nil)
		if e != nil {
			return e
		}
	}
	_, e = g.commitAutoReplacementLocked(&n)
	return e
}
