package core

import (
	"context"
	"strings"
	"time"
)

const ddnsSyncOperation = "ddns.fixture_sync"

// Sharing kind=ddns does not grant the fixture protocol authority over other
// providers. Check the complete passive fixture shape before any typed intent.
func isDDNSFixtureSpec(s Spec) bool {
	return s.Kind == "ddns" && s.DDNS != nil && s.CloudflareDNS == nil && s.DDNS.Provider == "fixture-v1" && validateDDNS(s) == nil
}

func (g *Gateway) ddnsUnknownLocked(name string) bool {
	for _, j := range g.state.Jobs {
		if j.Service == name && j.Operation == ddnsSyncOperation && (j.Status == "unknown" || j.Status == "running") {
			return true
		}
	}
	return false
}
func (g *Gateway) ddnsSpecLocked(name string) (Spec, error) {
	for _, s := range g.state.Services {
		if s.Name == name && isDDNSFixtureSpec(s) {
			return copySpec(s), nil
		}
	}
	return Spec{}, fail("ddns_unavailable")
}
func (g *Gateway) PreviewDDNSFixture(p Principal, name string) (Plan, error) {
	if e := g.authorizePrincipal(p, true); e != nil {
		return Plan{}, e
	}
	if !auditAccess(p, name) {
		return Plan{}, fail("forbidden")
	}
	g.mu.Lock()
	if e := g.authorizeLocked(p, true); e != nil {
		g.mu.Unlock()
		return Plan{}, e
	}
	if g.closed {
		g.mu.Unlock()
		return Plan{}, fail("closed")
	}
	s, e := g.ddnsSpecLocked(name)
	version := g.state.Version
	g.mu.Unlock()
	if e != nil {
		return Plan{}, e
	}
	if !s.Enabled {
		return Plan{}, fail("ddns_disabled")
	}
	plan, e := g.previewOperation(p, s, nil, nil, ddnsSyncOperation)
	if e != nil {
		return Plan{}, e
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		delete(g.plans, plan.ID)
		return Plan{}, fail("closed")
	}
	if g.state.WriteBlocked {
		delete(g.plans, plan.ID)
		return Plan{}, fail("recovery_required")
	}
	if g.ddnsUnknownLocked(name) {
		delete(g.plans, plan.ID)
		return Plan{}, fail("ddns_reconcile_required")
	}
	if g.state.Version != version || plan.Version != version {
		delete(g.plans, plan.ID)
		return Plan{}, fail("config_conflict")
	}
	plan.Operation = ddnsSyncOperation
	if e = g.previewCapacity(plan); e != nil {
		delete(g.plans, plan.ID)
		return Plan{}, e
	}
	stored := plan
	stored.After = copySpec(plan.After)
	if plan.Before != nil {
		before := copySpec(*plan.Before)
		stored.Before = &before
	}
	g.plans[plan.ID] = stored
	return plan, nil
}
func (g *Gateway) finishDDNSLocked(j Job, status, code string, verification bool) (Job, error) {
	next := clone(g.state)
	j.Status = status
	j.Code = code
	found := false
	for i, old := range next.Jobs {
		if old.ID == j.ID {
			next.Jobs[i] = j
			found = true
			break
		}
	}
	if !found {
		return Job{}, fail("ddns_unavailable")
	}
	action := ddnsSyncOperation
	if verification {
		action = "ddns.fixture_verify"
	}
	next.Audit = append(next.Audit, Audit{JobID: j.ID, Actor: j.Actor, Action: action, Digest: j.Digest, Status: j.Status, At: g.now(), Service: j.Service})
	if e := stateCapacity(next); e != nil {
		return Job{}, e
	}
	if e := g.writer.Save(next); e != nil {
		// Keep the original receipt unresolved; a local readback save is not a new
		// provider execution. No unrelated historical job is re-labelled unknown.
		g.state.WriteBlocked = true
		g.invalidateFileAccessLocked()
		g.refreshBusinessAuthLocked()
		g.quarantineSTUNLocked()
		for i, old := range g.state.Jobs {
			if old.ID == j.ID {
				g.state.Jobs[i].Status = "unknown"
				g.state.Jobs[i].Code = "persistence_uncertain"
			}
		}
		return Job{}, fail("outcome_unknown")
	}
	g.state = next
	return j, nil
}
func (g *Gateway) VerifyDDNSFixture(p Principal, jobID string) (Job, error) {
	if e := g.authorizePrincipal(p, true); e != nil {
		return Job{}, e
	}
	if len(jobID) != 48 || strings.Trim(jobID, "0123456789abcdef") != "" {
		return Job{}, fail("ddns_unavailable")
	}
	g.mu.Lock()
	if e := g.authorizeLocked(p, true); e != nil {
		g.mu.Unlock()
		return Job{}, e
	}
	if g.closed {
		g.mu.Unlock()
		return Job{}, fail("closed")
	}
	if g.state.WriteBlocked {
		g.mu.Unlock()
		return Job{}, fail("recovery_required")
	}
	var job Job
	for _, j := range g.state.Jobs {
		if j.ID == jobID && j.Operation == ddnsSyncOperation {
			job = j
			break
		}
	}
	if job.ID == "" {
		g.mu.Unlock()
		return Job{}, fail("ddns_unavailable")
	}
	if job.Actor != p.Actor || !auditAccess(p, job.Service) {
		g.mu.Unlock()
		return Job{}, fail("forbidden")
	}
	s, e := g.ddnsSpecLocked(job.Service)
	if e != nil || s.DDNS == nil || digest(s) != job.Digest {
		g.mu.Unlock()
		return Job{}, fail("config_conflict")
	}
	if job.Status != "unknown" {
		g.mu.Unlock()
		return job, nil
	}
	g.mu.Unlock()
	select {
	case g.ddnsReadBudget <- struct{}{}:
		defer func() { <-g.ddnsReadBudget }()
	default:
		return Job{}, fail("ddns_busy")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	wire := newDDNSWire(*s.DDNS)
	defer wire.transport.CloseIdleConnections()
	status, code := "unknown", "ddns_receipt_unknown"
	if wire.hello(ctx) {
		status, code = wire.verify(ctx, *s.DDNS, job)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, true); e != nil {
		return Job{}, e
	}
	if g.closed {
		return Job{}, fail("closed")
	}
	if g.state.WriteBlocked {
		return Job{}, fail("recovery_required")
	}
	current, e := g.ddnsSpecLocked(job.Service)
	if e != nil || digest(current) != job.Digest {
		return Job{}, fail("config_conflict")
	}
	for _, j := range g.state.Jobs {
		if j.ID == job.ID {
			if j.Status != "unknown" {
				return j, nil
			}
			job = j
			break
		}
	}
	if status == "unknown" {
		return job, nil
	}
	return g.finishDDNSLocked(job, status, code, true)
}
