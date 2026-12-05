package core

import (
	"context"
	"happy.local/happy/internal/stunwire"
	"net/netip"
	"time"
)

type stunRun struct {
	cancel                  context.CancelFunc
	service, digest, reason string
	principal               Principal
}

func (g *Gateway) cancelSTUNServiceLocked(service, reason string) {
	for _, run := range g.stunActive {
		if run.service == service {
			run.reason = reason
			run.cancel()
		}
	}
}
func (g *Gateway) cancelAllSTUNLocked(reason string) {
	for _, run := range g.stunActive {
		run.reason = reason
		run.cancel()
	}
}

// A main-state persistence fence cannot leave live observation receipts running.
// This is RAM-only evidence of uncertainty, never a retry of the failed save.
func (g *Gateway) quarantineSTUNLocked() {
	g.quarantineWOLLocked()
	g.cancelAllSTUNLocked("stun_cancelled")
	for i := range g.state.Jobs {
		j := &g.state.Jobs[i]
		if j.Operation == stunProbeOperation && j.Status == "running" {
			j.Status, j.Code, j.STUN = "unknown", "persistence_uncertain", nil
		}
	}
}
func (g *Gateway) PreviewSTUNProbe(p Principal, name string) (Plan, error) {
	g.mu.Lock()
	if e := g.authorizeLocked(p, true); e != nil {
		g.mu.Unlock()
		return Plan{}, e
	}
	if !auditAccess(p, name) {
		g.mu.Unlock()
		return Plan{}, fail("forbidden")
	}
	spec, e := g.stunSpecLocked(name)
	g.mu.Unlock()
	if e != nil {
		return Plan{}, e
	}
	if !spec.Enabled {
		return Plan{}, fail("stun_disabled")
	}
	return g.previewOperation(p, spec, nil, nil, stunProbeOperation)
}
func (g *Gateway) ExecuteSTUNProbe(p Principal, id, key string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, true); e != nil {
		return Job{}, e
	}
	if len(key) < 3 || len(key) > 128 {
		return Job{}, fail("invalid_key")
	}
	index := p.Actor + ":" + key
	if jid, ok := g.state.Keys[index]; ok {
		for _, j := range g.state.Jobs {
			if j.ID == jid {
				if !auditAccess(p, j.Service) {
					return Job{}, fail("forbidden")
				}
				if j.PlanID != id || j.Operation != stunProbeOperation {
					return Job{}, fail("idempotency_conflict")
				}
				return g.publicSTUNJob(j), nil
			}
		}
	}
	if g.state.WriteBlocked {
		return Job{}, fail("recovery_required")
	}
	plan, ok := g.plans[id]
	if !ok {
		return Job{}, fail("plan_missing")
	}
	if plan.Operation != stunProbeOperation || plan.After.Kind != "stun" {
		return Job{}, fail("typed_operation_required")
	}
	if !auditAccess(p, plan.After.Name) {
		return Job{}, fail("forbidden")
	}
	if !g.planIdentityMatchesLocked(p, plan) {
		return Job{}, fail("approval_binding")
	}
	for _, old := range g.state.Jobs {
		if old.PlanID == id {
			return Job{}, fail("approval_consumed")
		}
	}
	if plan.Cancelled {
		return Job{}, fail("cancelled")
	}
	if !g.now().Before(plan.Expires) {
		return Job{}, fail("approval_expired")
	}
	if plan.Version != g.state.Version {
		return Job{}, fail("config_conflict")
	}
	spec, e := g.stunSpecLocked(plan.After.Name)
	if e != nil {
		return Job{}, e
	}
	if !spec.Enabled {
		return Job{}, fail("stun_disabled")
	}
	if digest(spec) != plan.Digest {
		return Job{}, fail("config_conflict")
	}
	if e = validateSTUN(spec); e != nil {
		return Job{}, e
	}
	if e = validateSTUNManagement(spec, g.managementPort); e != nil {
		return Job{}, e
	}
	if len(g.stunActive)+len(g.wolActive) >= 4 || len(g.state.Jobs) >= 10000 {
		return Job{}, fail("stun_busy")
	}
	for _, run := range g.stunActive {
		if run.service == spec.Name {
			return Job{}, fail("stun_busy")
		}
	}
	j := Job{Operation: stunProbeOperation, Service: spec.Name, PlanID: id, ID: NewID(), Actor: p.Actor, Key: key, Digest: plan.Digest, Status: "running", At: g.now().UTC(), Version: g.state.Version}
	if e = g.operationCapacity(plan, j, index); e != nil {
		return Job{}, e
	}
	next := clone(g.state)
	next.Jobs = append(next.Jobs, j)
	next.Keys[index] = j.ID
	if e = g.writer.Save(next); e != nil {
		g.fence(next)
		return Job{}, fail("outcome_unknown")
	}
	g.state = next
	if g.stunActive == nil {
		g.stunActive = map[string]*stunRun{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(spec.STUN.TimeoutMS)*time.Millisecond)
	run := &stunRun{cancel: cancel, service: spec.Name, digest: plan.Digest, principal: p}
	g.stunActive[j.ID] = run
	g.stunWorkers.Add(1)
	go g.runSTUNProbe(ctx, j, spec, run)
	return g.publicSTUNJob(j), nil
}
func (g *Gateway) runSTUNProbe(ctx context.Context, job Job, spec Spec, run *stunRun) {
	defer g.stunWorkers.Done()
	defer run.cancel()
	guard := func(write func() error) error {
		g.mu.Lock()
		defer g.mu.Unlock()
		if ctx.Err() != nil || g.closed || g.state.WriteBlocked {
			return fail("stun_cancelled")
		}
		if e := g.authorizeLocked(run.principal, true); e != nil || !auditAccess(run.principal, spec.Name) {
			return fail("stun_cancelled")
		}
		current, e := g.stunSpecLocked(spec.Name)
		if e != nil || !current.Enabled || digest(current) != run.digest {
			return fail("stun_config_changed")
		}
		return write()
	}
	var observation stunwire.Observation
	var err error
	if spec.STUN.Transport == "tcp" {
		observation, err = stunwire.ProbeTCPGuarded(ctx, spec.STUN.Server, time.Duration(spec.STUN.TimeoutMS)*time.Millisecond, guard)
	} else {
		observation, err = stunwire.Probe(ctx, stunwire.Config{Server: spec.STUN.Server, TimeoutMS: spec.STUN.TimeoutMS, Attempts: spec.STUN.Attempts}, guard)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	defer delete(g.stunActive, job.ID)
	if g.state.WriteBlocked {
		g.quarantineSTUNLocked()
		return
	}
	current, e := g.stunSpecLocked(spec.Name)
	if run.reason != "" {
		err = fail(run.reason)
	} else if g.closed || g.authorizeLocked(run.principal, true) != nil || !auditAccess(run.principal, spec.Name) {
		err = fail("stun_cancelled")
	} else if e != nil || !current.Enabled || digest(current) != run.digest {
		err = fail("stun_config_changed")
	}
	result := job
	result.Status = "failed"
	result.Code = "stun_unavailable"
	if err != nil {
		if validSTUNCode(err.Error()) {
			result.Code = err.Error()
		}
	} else {
		result.Status = "succeeded"
		result.Code = ""
		fingerprint := "absent"
		if observation.Fingerprint {
			fingerprint = "valid"
		}
		result.STUN = &STUNObservation{Scope: "loopback-only", Server: spec.STUN.Server, Transport: spec.STUN.Transport, Mapped: observation.Mapped.String(), ObservedAt: g.now().UTC(), ElapsedMS: observation.ElapsedMS, Attempts: observation.Attempts, Fingerprint: fingerprint}
	}
	next := clone(g.state)
	found := false
	for i := range next.Jobs {
		if next.Jobs[i].ID == job.ID {
			next.Jobs[i] = result
			found = true
			break
		}
	}
	if !found {
		return
	}
	next.Audit = append(next.Audit, Audit{JobID: result.ID, Actor: result.Actor, Action: stunProbeOperation, Digest: result.Digest, Status: result.Status, At: g.now(), Service: spec.Name})
	// Each ordinary mutation leaves16KiB recovery reserve. At most4 bounded STUN
	// completions consume that reserve; failure still fences/cancels every probe.
	if e = g.writer.Save(next); e != nil {
		g.fence(next)
		return
	}
	g.state = next
}
func (g *Gateway) ReadSTUNProbe(p Principal, id string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, false); e != nil {
		return Job{}, e
	}
	if len(id) != 48 {
		return Job{}, fail("stun_unavailable")
	}
	for _, j := range g.state.Jobs {
		if j.ID == id && j.Operation == stunProbeOperation {
			if !auditAccess(p, j.Service) {
				return Job{}, fail("forbidden")
			}
			return g.publicSTUNJob(j), nil
		}
	}
	return Job{}, fail("stun_unavailable")
}
func (g *Gateway) CancelSTUNProbe(p Principal, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, true); e != nil {
		return e
	}
	for _, j := range g.state.Jobs {
		if j.ID == id && j.Operation == stunProbeOperation {
			if !auditAccess(p, j.Service) {
				return fail("forbidden")
			}
			if run := g.stunActive[id]; run != nil {
				run.reason = "stun_cancelled"
				run.cancel()
			}
			return nil
		}
	}
	return fail("stun_unavailable")
}
func (g *Gateway) publicSTUNJob(j Job) Job {
	j = sanitizeSTUNJob(j)
	j.Actor = g.pseudonym("actor", j.Actor)
	return j
}
func sanitizeSTUNJob(j Job) Job {
	j = cloneJob(j)
	j.Key = ""
	if !auditStatuses[j.Status] {
		j.Status = "unknown"
		j.Code = "stun_invalid_response"
	}
	if j.Code != "" && j.Code != "interrupted" && j.Code != "persistence_uncertain" && !validSTUNCode(j.Code) {
		j.Code = "redacted"
	}
	if j.Operation != stunProbeOperation {
		j.STUN = nil
		return j
	}
	if j.Status != "succeeded" {
		j.STUN = nil
		return j
	}
	o := j.STUN
	valid := o != nil
	if valid {
		_, e := stunwire.Endpoint(o.Server)
		a, ae := netip.ParseAddrPort(o.Mapped)
		valid = e == nil && ae == nil && a.String() == o.Mapped && a.Port() > 0 && !a.Addr().IsUnspecified() && !a.Addr().IsMulticast() && !a.Addr().Is4In6() && a.Addr().Zone() == "" && a.Addr() != netip.MustParseAddr("255.255.255.255") && o.Scope == "loopback-only" && !o.ObservedAt.IsZero() && o.ElapsedMS >= 0 && o.ElapsedMS <= 10000 && validSTUNTransport(o.Transport, o.Attempts) && (o.Fingerprint == "valid" || o.Fingerprint == "absent")
	}
	if !valid {
		j.STUN = nil
		j.Status = "unknown"
		j.Code = "stun_invalid_response"
	}
	return j
}
