package core

import (
	"reflect"
	"time"
)

func (g *Gateway) PreviewFrontendTLS(p Principal, d FrontendTLSDraft) (FrontendTLSPlan, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.frontendTLSOwnerLocked(p); e != nil {
		return FrontendTLSPlan{}, e
	}
	if n := g.nativeSharedTLS; n != nil && n.listen == d.Listen {
		return FrontendTLSPlan{}, fail("frontend_acme_native_profile_locked")
	}
	if d.Version != g.state.Version {
		return FrontendTLSPlan{}, fail("config_conflict")
	}
	if d.Lock && d.Enabled {
		return FrontendTLSPlan{}, fail("frontend_tls_invalid")
	}
	policies, review, first, e := g.frontendTLSProposalSetLocked(p, d)
	if e != nil {
		return FrontendTLSPlan{}, e
	}
	policy := policies[0]
	for id := range g.frontendTLSApprovals {
		plan, ok := g.plans[id]
		if !ok || !g.now().Before(plan.Expires) {
			delete(g.frontendTLSApprovals, id)
		}
	}
	for id, plan := range g.plans {
		if !g.now().Before(plan.Expires) {
			g.cancelBackendPreflightLocked(id)
			delete(g.plans, id)
			delete(g.frontendTLSApprovals, id)
		}
	}
	if len(g.plans) >= 256 || len(g.state.Jobs) >= 10000 || len(g.state.Audit) >= 20000 || len(g.state.Snapshots) >= 128 || g.state.Version >= 9007199254740991 {
		return FrontendTLSPlan{}, fail("capacity")
	}
	proposed := markFrontendHTTPS(g.state.Services, policy.Listen)
	if e := validateServices(proposed); e != nil {
		return FrontendTLSPlan{}, e
	}
	before := copySpec(first)
	first.FrontendProtocol = "https"
	plan := Plan{authority: p.authority, IdentityEpoch: p.IdentityEpoch, AuthVersion: p.AuthVersion, IdentityVersion: g.state.Identity.Version(), Operation: frontendTLSOperation, ID: NewID(), Actor: p.Actor, Session: p.Session, Version: g.state.Version, Before: &before, After: first, Expires: g.now().Add(2 * time.Minute), Digest: frontendPolicySetDigest(policies, review)}
	g.plans[plan.ID] = plan
	if g.frontendTLSApprovals == nil {
		g.frontendTLSApprovals = map[string]frontendTLSApproval{}
	}
	g.frontendTLSApprovals[plan.ID] = frontendTLSApproval{policy: policy, policies: copyFrontendPolicies(policies), explicitSet: len(d.Certificates) > 0, review: review, lock: d.Lock}
	public := plan
	public.After = copySpec(plan.After)
	if plan.Before != nil {
		prior := copySpec(*plan.Before)
		public.Before = &prior
	}
	visible := review
	visible.RedirectHosts = append([]string{}, review.RedirectHosts...)
	visible.PreviousRedirectHosts = append([]string{}, review.PreviousRedirectHosts...)
	visible.Routes = append([]FrontendTLSRouteReview{}, review.Routes...)
	visible.HTTPHosts = append([]string{}, review.HTTPHosts...)
	visible.PreviousHTTPHosts = append([]string{}, review.PreviousHTTPHosts...)
	visible.Hosts = append([]string{}, review.Hosts...)
	visible.Services = append([]string{}, review.Services...)
	visible.Certificates = copyFrontendReviews(review.Certificates)
	visible.PreviousCertificates = copyFrontendReviews(review.PreviousCertificates)
	return FrontendTLSPlan{Plan: public, TLS: visible}, nil
}
func (g *Gateway) ExecuteFrontendTLS(p Principal, id, key string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, true); e != nil {
		return Job{}, e
	}
	if !auditFullAccess(p) {
		return Job{}, fail("forbidden")
	}
	if len(key) < 3 || len(key) > 128 {
		return Job{}, fail("invalid_key")
	}
	index := p.Actor + ":" + key
	if jid, ok := g.state.Keys[index]; ok {
		for _, job := range g.state.Jobs {
			if job.ID == jid {
				if job.PlanID != id || job.Operation != frontendTLSOperation {
					return Job{}, fail("idempotency_conflict")
				}
				return g.publicFrontendTLSJob(job), nil
			}
		}
	}
	if e := g.frontendTLSOwnerLocked(p); e != nil {
		return Job{}, e
	}
	plan, ok := g.plans[id]
	approval, found := g.frontendTLSApprovals[id]
	if !ok || !found {
		return Job{}, fail("plan_missing")
	}
	if n := g.nativeSharedTLS; n != nil && n.listen == approval.policy.Listen {
		return Job{}, fail("frontend_acme_native_profile_locked")
	}
	if plan.Operation != frontendTLSOperation || !g.planIdentityMatchesLocked(p, plan) {
		return Job{}, fail("approval_binding")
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
	for _, job := range g.state.Jobs {
		if job.PlanID == id {
			return Job{}, fail("approval_consumed")
		}
	}
	if plan.Digest != frontendPolicySetDigest(approval.policies, approval.review) {
		return Job{}, fail("approval_binding")
	}
	d := FrontendTLSDraft{RedirectHosts: append([]string{}, approval.policy.RedirectHosts...), HTTPHosts: append([]string{}, approval.policy.HTTPHosts...), Listen: approval.policy.Listen, Enabled: approval.policy.Enabled, Lock: approval.lock, Version: plan.Version}
	if d.Enabled && (approval.explicitSet || len(approval.policies) > 1) {
		for _, r := range approval.policies {
			d.Certificates = append(d.Certificates, FrontendTLSCertificateDraft{Certificate: r.Certificate, MaterialID: r.MaterialID, Hosts: append([]string{}, r.Hosts...)})
		}
	} else {
		d.Certificate = approval.policy.Certificate
		d.MaterialID = approval.policy.MaterialID
	}
	candidates, review, _, e := g.frontendTLSProposalSetLocked(p, d)
	if e != nil {
		return Job{}, e
	}
	if !reflect.DeepEqual(candidates, approval.policies) || !reflect.DeepEqual(review, approval.review) {
		return Job{}, fail("config_conflict")
	}
	policies := copyFrontendPolicies(approval.policies)
	policy := policies[0]
	if policy.Enabled {
		if e := g.frontendAcquireSetLocked(policies, false); e != nil {
			return Job{}, e
		}
	}
	job := Job{Operation: frontendTLSOperation, Service: plan.After.Name, PlanID: id, ID: NewID(), Actor: p.Actor, Key: key, Digest: plan.Digest, Status: "running", At: g.now().UTC(), Version: g.state.Version + 1}
	previous := clone(g.state)
	pending := clone(g.state)
	pending.Snapshots = append(pending.Snapshots, ConfigSnapshot{Version: pending.Version, Services: append([]Spec{}, pending.Services...)})
	pending.Services = markFrontendHTTPS(pending.Services, policy.Listen)
	for i := range policies {
		policies[i].JobID = job.ID
		policies[i].Pending = true
	}
	policy = policies[0]
	putFrontendPolicies(&pending, policies)
	frontendGroupSchema(&pending)
	pending.Jobs = append(pending.Jobs, job)
	pending.Keys[index] = job.ID
	desired := clone(pending)
	for i := range policies {
		policies[i].Pending = false
	}
	policy = policies[0]
	putFrontendPolicies(&desired, policies)
	desired.Version++
	desired.AppliedVersion = 0
	terminal := clone(desired)
	terminal.Jobs[len(terminal.Jobs)-1].Status = "succeeded"
	terminal.Audit = append(terminal.Audit, Audit{JobID: job.ID, Actor: p.Actor, Action: frontendTLSOperation, Digest: job.Digest, Status: "succeeded", At: g.now(), Service: job.Service})
	for _, state := range []diskState{pending, desired, terminal} {
		if !validFrontendTLSPolicies(state) {
			return Job{}, fail("frontend_tls_state_invalid")
		}
		if e = stateCapacity(state); e != nil {
			return Job{}, e
		}
	}
	if e = g.writer.Save(pending); e != nil {
		g.fence(pending)
		g.stopUnencryptedFrontendLocked(policy.Listen)
		return Job{}, fail("outcome_unknown")
	}
	g.state = pending
	g.cancelInvalidBackendPreflightsLocked()
	if reason := g.frontendPublishAuthorityLocked(p, plan); reason != "" {
		return g.rejectFrontendPublishLocked(previous, job, policies, index, reason)
	}
	if policy.Enabled {
		if e = g.frontendAcquireSetLocked(policies, true); e != nil {
			return g.rejectFrontendPublishLocked(previous, job, policies, index, "frontend_tls_unavailable")
		}
	}
	if e = g.writer.Save(desired); e != nil {
		g.fence(desired)
		g.stopUnencryptedFrontendLocked(policy.Listen)
		return Job{}, fail("outcome_unknown")
	}
	g.state = desired
	g.cancelInvalidBackendPreflightsLocked()
	if reason := g.frontendPublishAuthorityLocked(p, plan); reason != "" {
		return g.rejectFrontendPublishLocked(previous, job, policies, index, reason)
	}
	if approval.lock && g.frontendTLSProvider != nil {
		for _, r := range policies {
			g.frontendTLSProvider.lock(r.MaterialID)
		}
	}
	applyError := g.applyFrontendTLSLocked(policy)
	if applyError != nil {
		return g.rejectFrontendPublishLocked(previous, job, policies, index, "frontend_tls_unavailable")
	}
	finished := clone(g.state)
	finished.Jobs[len(finished.Jobs)-1].Status = "succeeded"
	status, code := "succeeded", ""
	finished.Jobs[len(finished.Jobs)-1].Status = status
	finished.Jobs[len(finished.Jobs)-1].Code = code
	finished.Audit = append(finished.Audit, Audit{JobID: job.ID, Actor: p.Actor, Action: frontendTLSOperation, Digest: job.Digest, Status: status, At: g.now(), Service: job.Service})
	finished.AppliedVersion = finished.Version
	if e = g.writer.Save(finished); e != nil {
		g.fence(finished)
		if len(approval.review.PreviousHTTPHosts)+len(approval.review.PreviousRedirectHosts) > 0 {
			g.stopFrontendListenerLocked(policy.Listen)
		}
		return Job{}, fail("outcome_unknown")
	}
	g.state = finished
	g.cancelInvalidBackendPreflightsLocked()
	for _, r := range policies {
		delete(g.frontendTLSStages, r.MaterialID)
	}
	g.frontendReleaseUnreferencedLocked(previous.TLSListeners, false)
	for _, r := range previous.TLSListeners {
		if r.Listen == policy.Listen && r.ManualCustody != "" {
			g.forgetFrontendManualFileLocked(r.Listen)
		}
	}
	return g.publicFrontendTLSJob(finished.Jobs[len(finished.Jobs)-1]), nil
}
func (g *Gateway) publicFrontendTLSJob(j Job) Job {
	j = cloneJob(j)
	j.Key = ""
	j.Actor = g.pseudonym("actor", j.Actor)
	if !auditStatuses[j.Status] {
		j.Status = "unknown"
	}
	if j.Code != "" && j.Code != "interrupted" && j.Code != "persistence_uncertain" && !validFrontendTLSCode(j.Code) {
		j.Code = "redacted"
	}
	return j
}

func (g *Gateway) CancelFrontendTLS(p Principal, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.frontendTLSOwnerLocked(p); e != nil {
		return e
	}
	plan, ok := g.plans[id]
	if !ok || plan.Operation != frontendTLSOperation {
		return fail("plan_missing")
	}
	if !g.planIdentityMatchesLocked(p, plan) {
		return fail("approval_binding")
	}
	for _, job := range g.state.Jobs {
		if job.PlanID == id {
			return fail("approval_consumed")
		}
	}
	plan.Cancelled = true
	g.plans[id] = plan
	return nil
}
func (g *Gateway) ReadFrontendTLSReceipt(p Principal, id string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, false); e != nil {
		return Job{}, e
	}
	if !auditFullAccess(p) {
		return Job{}, fail("forbidden")
	}
	if !frontendHex(id, 24) {
		return Job{}, fail("frontend_tls_unavailable")
	}
	for _, j := range g.state.Jobs {
		if j.ID == id && j.Operation == frontendTLSOperation {
			return g.publicFrontendTLSJob(j), nil
		}
	}
	return Job{}, fail("frontend_tls_unavailable")
}

func (g *Gateway) frontendPublishAuthorityLocked(p Principal, plan Plan) string {
	if !g.now().Before(plan.Expires) {
		return "frontend_tls_approval_expired"
	}
	if g.authorizeLocked(p, true) != nil || !g.planIdentityMatchesLocked(p, plan) {
		return "frontend_tls_authority_expired"
	}
	return ""
}

// A known pre-publication rejection keeps a previously confirmed TLS policy.
// A first TLS transition is instead left stopped: no plaintext fallback after
// its durable security intent. This is not recovery authorization or a retry.
func (g *Gateway) rejectFrontendPublishLocked(previous diskState, job Job, policies []frontendTLSPolicy, index, reason string) (Job, error) {
	failed := clone(previous)
	policy := policies[0]
	job.Status = "failed"
	job.Code = reason
	failed.Jobs = append(failed.Jobs, job)
	failed.Keys[index] = job.ID
	hadPolicy := false
	for _, old := range previous.TLSListeners {
		if old.Listen == policy.Listen {
			hadPolicy = true
		}
	}
	if !hadPolicy {
		for i := range policies {
			policies[i].Enabled = false
			policies[i].Locked = true
			policies[i].Pending = false
			policies[i].JobID = job.ID
		}
		putFrontendPolicies(&failed, policies)
		frontendGroupSchema(&failed)
		failed.Services = markFrontendHTTPS(failed.Services, policy.Listen)
		failed.Snapshots = append(failed.Snapshots, ConfigSnapshot{Version: failed.Version, Services: append([]Spec{}, previous.Services...)})
		failed.Version++
		g.stopFrontendListenerLocked(policy.Listen)
	}
	// Only discard new candidate keys; never retire any prior confirmed source.
	for _, candidate := range policies {
		referenced := false
		for _, old := range previous.TLSListeners {
			if old.MaterialID == candidate.MaterialID {
				referenced = true
			}
		}
		if !referenced && g.frontendTLSProvider != nil {
			g.frontendTLSProvider.lock(candidate.MaterialID)
			delete(g.frontendTLSStages, candidate.MaterialID)
		}
	}
	failed.Audit = append(failed.Audit, Audit{JobID: job.ID, Actor: job.Actor, Action: frontendTLSOperation, Digest: job.Digest, Status: "failed", At: g.now(), Service: job.Service})
	if e := stateCapacity(failed); e != nil {
		g.fence(failed)
		return Job{}, fail("outcome_unknown")
	}
	if e := g.writer.Save(failed); e != nil {
		g.fence(failed)
		return Job{}, fail("outcome_unknown")
	}
	g.state = failed
	g.cancelInvalidBackendPreflightsLocked()
	if hadPolicy {
		if old, ok := g.frontendPolicyLocked(policy.Listen); ok && old.Enabled {
			if runtime, e := g.frontendRuntimeLocked(old); e == nil {
				if h := g.httpListeners[policy.Listen]; h != nil && h.tlsEnabled && h.healthy() {
					h.installFrontendRuntime(runtime)
				} else {
					_ = g.applyFrontendTLSLocked(old)
				}
			}
		}
	}
	return g.publicFrontendTLSJob(job), nil
}
