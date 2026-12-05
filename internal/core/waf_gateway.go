package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/waf"
	"time"
)

func wafReviewDigest(r WAFReview) string {
	b, _ := json.Marshal(r)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
func (g *Gateway) clearWAFStagesLocked() {
	for id, s := range g.wafStages {
		_ = s.engine.Close()
		delete(g.wafStages, id)
	}
}
func (g *Gateway) expireWAFStagesLocked() {
	for id, s := range g.wafStages {
		if !g.now().Before(s.public.Expires) {
			_ = s.engine.Close()
			delete(g.wafStages, id)
		}
	}
	for id := range g.wafApprovals {
		p, ok := g.plans[id]
		if !ok || !g.now().Before(p.Expires) {
			delete(g.wafApprovals, id)
		}
	}
}
func (g *Gateway) StageWAF(ctx context.Context, p Principal, d WAFStageDraft) (WAFStagePublic, error) {
	if ctx == nil {
		return WAFStagePublic{}, fail("waf_invalid")
	}
	g.mu.Lock()
	if e := g.wafOwnerLocked(p, d.Service, true); e != nil {
		g.mu.Unlock()
		return WAFStagePublic{}, e
	}
	g.expireWAFStagesLocked()
	if !g.wafLedgerCapacityLocked(d.Service) {
		g.mu.Unlock()
		return WAFStagePublic{}, fail("capacity")
	}
	s, ok := wafService(g.state, d.Service)
	if !ok || !wafEligible(s) {
		g.mu.Unlock()
		return WAFStagePublic{}, fail("waf_protocol_unsupported")
	}
	if d.Version != g.state.Version {
		g.mu.Unlock()
		return WAFStagePublic{}, fail("config_conflict")
	}
	if len(g.wafStages) >= 8 || g.wafCompiling >= 2 {
		g.mu.Unlock()
		return WAFStagePublic{}, fail("capacity")
	}
	sd := wafSpecDigest(s)
	g.wafCompiling++
	g.wafWorkers.Add(1)
	g.mu.Unlock()
	engine, e := waf.Compile(ctx, d.Policy)
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.wafWorkers.Done()
	g.wafCompiling--
	if e != nil {
		return WAFStagePublic{}, fail("waf_invalid")
	}
	keep := false
	defer func() {
		if !keep {
			_ = engine.Close()
		}
	}()
	if e = g.wafOwnerLocked(p, d.Service, true); e != nil {
		return WAFStagePublic{}, e
	}
	s, ok = wafService(g.state, d.Service)
	if ctx.Err() != nil || !ok || d.Version != g.state.Version || sd != wafSpecDigest(s) {
		return WAFStagePublic{}, fail("config_conflict")
	}
	if len(g.wafStages) >= 8 {
		return WAFStagePublic{}, fail("capacity")
	}
	public := WAFStagePublic{ID: NewID(), Service: d.Service, Digest: engine.Digest(), Version: d.Version, Expires: g.now().Add(2 * time.Minute)}
	if g.wafStages == nil {
		g.wafStages = map[string]wafStage{}
	}
	g.wafStages[public.ID] = wafStage{public: public, principal: p, specDigest: sd, engine: engine}
	keep = true
	return public, nil
}
func (g *Gateway) PreviewWAF(ctx context.Context, p Principal, d WAFDraft) (WAFPlan, error) {
	if ctx == nil || ctx.Err() != nil {
		return WAFPlan{}, fail("waf_canceled")
	}
	if d.RollbackRevision != 0 {
		if !d.Enabled || d.StageID != "" {
			return WAFPlan{}, fail("waf_invalid")
		}
		g.mu.Lock()
		if e := g.wafOwnerLocked(p, d.Service, true); e != nil {
			g.mu.Unlock()
			return WAFPlan{}, e
		}
		if d.Version != g.state.Version {
			g.mu.Unlock()
			return WAFPlan{}, fail("config_conflict")
		}
		b, _ := wafStateBinding(g.state, d.Service)
		var policy waf.Policy
		found := false
		for _, v := range b.Versions {
			if v.Revision == d.RollbackRevision {
				policy = v.Policy
				found = true
			}
		}
		g.mu.Unlock()
		if !found {
			return WAFPlan{}, fail("waf_revision_missing")
		}
		stage, e := g.StageWAF(ctx, p, WAFStageDraft{Service: d.Service, Version: d.Version, Policy: policy})
		if e != nil {
			return WAFPlan{}, e
		}
		d.StageID = stage.ID
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.wafOwnerLocked(p, d.Service, true); e != nil {
		return WAFPlan{}, e
	}
	g.expireWAFStagesLocked()
	if d.Version != g.state.Version {
		return WAFPlan{}, fail("config_conflict")
	}
	s, ok := wafService(g.state, d.Service)
	if !ok || !wafEligible(s) {
		return WAFPlan{}, fail("waf_protocol_unsupported")
	}
	var policy waf.Policy
	var dg string
	if d.Enabled {
		st, ok := g.wafStages[d.StageID]
		if !ok || st.public.Service != d.Service || st.public.Version != d.Version || st.specDigest != wafSpecDigest(s) || st.principal.authority != p.authority || st.principal.Session != p.Session || !g.now().Before(st.public.Expires) {
			return WAFPlan{}, fail("approval_binding")
		}
		policy = st.engine.Policy()
		dg = st.engine.Digest()
	} else {
		if d.StageID != "" || d.RollbackRevision != 0 {
			return WAFPlan{}, fail("waf_invalid")
		}
		b, ok := wafStateBinding(g.state, d.Service)
		if !ok {
			return WAFPlan{}, fail("waf_missing")
		}
		v := b.Versions[len(b.Versions)-1]
		policy = v.Policy
		dg = v.Digest
	}
	if !g.wafLedgerCapacityLocked(d.Service) {
		return WAFPlan{}, fail("capacity")
	}
	if len(g.plans) >= 256 || len(g.state.Jobs) >= 10000 || len(g.state.Audit) >= 20000 || len(g.state.Snapshots) >= ordinarySnapshotLimit || g.state.Version >= 9007199254740991 {
		return WAFPlan{}, fail("capacity")
	}
	_, exists := wafStateBinding(g.state, d.Service)
	if !exists && g.state.WAF != nil && len(g.state.WAF.Bindings) >= 16 {
		return WAFPlan{}, fail("capacity")
	}
	review := WAFReview{RestartRestore: g.wafRestartLocked[d.Service], Service: d.Service, Enabled: d.Enabled, Digest: dg, Engine: waf.EngineVersion, Mode: policy.Mode, Rules: len(policy.Rules), Exceptions: len(policy.Exceptions), SpecDigest: wafSpecDigest(s), RollbackRevision: d.RollbackRevision, Policy: policy}
	before := copySpec(s)
	plan := Plan{authority: p.authority, IdentityEpoch: p.IdentityEpoch, AuthVersion: p.AuthVersion, IdentityVersion: g.state.Identity.Version(), Operation: wafOperation, ID: NewID(), Actor: p.Actor, Session: p.Session, Version: g.state.Version, Before: &before, After: copySpec(s), Expires: g.now().Add(2 * time.Minute), Digest: wafReviewDigest(review)}
	g.plans[plan.ID] = plan
	if g.wafApprovals == nil {
		g.wafApprovals = map[string]wafApproval{}
	}
	g.wafApprovals[plan.ID] = wafApproval{stageID: d.StageID, review: review}
	return WAFPlan{Plan: plan, WAF: review}, nil
}
func (g *Gateway) ExecuteWAF(p Principal, id, key string) (Job, error) {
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
				if g.wafRestartLocked[j.Service] {
					return Job{}, fail("waf_restart_locked")
				}
				if j.PlanID != id || j.Operation != wafOperation {
					return Job{}, fail("idempotency_conflict")
				}
				if e := g.wafOwnerLocked(p, j.Service, true); e != nil {
					return Job{}, e
				}
				return g.publicWAFJob(j), nil
			}
		}
	}
	plan, ok := g.plans[id]
	a, found := g.wafApprovals[id]
	if !ok || !found || plan.Operation != wafOperation {
		return Job{}, fail("plan_missing")
	}
	if e := g.wafOwnerLocked(p, plan.After.Name, true); e != nil {
		return Job{}, e
	}
	if !g.planIdentityMatchesLocked(p, plan) || plan.Digest != wafReviewDigest(a.review) {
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
	for _, j := range g.state.Jobs {
		if j.PlanID == id {
			return Job{}, fail("approval_consumed")
		}
	}
	s, ok := wafService(g.state, a.review.Service)
	if !ok || !wafEligible(s) || wafSpecDigest(s) != a.review.SpecDigest {
		return Job{}, fail("approval_binding")
	}
	dg, e := waf.DigestPolicy(a.review.Policy)
	if e != nil || dg != a.review.Digest {
		return Job{}, fail("waf_invalid")
	}
	var engine *waf.Engine
	if a.review.Enabled {
		st, ok := g.wafStages[a.stageID]
		if !ok || st.principal.authority != p.authority || st.public.Version != g.state.Version || st.specDigest != a.review.SpecDigest || st.engine.Digest() != dg || !g.now().Before(st.public.Expires) {
			return Job{}, fail("approval_binding")
		}
		engine = st.engine
	}
	job := Job{Operation: wafOperation, Service: s.Name, PlanID: id, ID: NewID(), Actor: p.Actor, Key: key, Digest: plan.Digest, Status: "running", At: g.now().UTC(), Version: g.state.Version + 1}
	g.ensureWAFLedgerLocked()
	pending := clone(g.state)
	b, exists := wafStateBinding(pending, s.Name)
	if !exists && pending.WAF != nil && len(pending.WAF.Bindings) >= 16 {
		return Job{}, fail("capacity")
	}
	b.Service = s.Name
	b.Enabled = a.review.Enabled
	b.Pending = true
	b.Revision = job.Version
	b.JobID = job.ID
	b.SpecDigest = a.review.SpecDigest
	if len(b.Versions) >= wafHistoryLimit {
		b.Versions = append([]wafVersion{}, b.Versions[len(b.Versions)-wafHistoryLimit+1:]...)
	}
	b.Versions = append(b.Versions, wafVersion{Revision: job.Version, Digest: dg, SpecDigest: b.SpecDigest, Policy: a.review.Policy, JobID: job.ID, Enabled: a.review.Enabled, RollbackRevision: a.review.RollbackRevision, RestartRestore: a.review.RestartRestore})
	putWAFBinding(&pending, b)
	pending.WAF.StoreID = g.wafLedger.StoreID
	raiseStateFeatureSchema(&pending)
	pending.Snapshots = append(pending.Snapshots, ConfigSnapshot{Version: pending.Version, Services: append([]Spec{}, pending.Services...)})
	pending.Jobs = append(pending.Jobs, job)
	pending.Keys[index] = job.ID
	desired := clone(pending)
	putWAFBinding(&desired, b)
	desired.Version++
	desired.AppliedVersion = 0
	terminal := clone(desired)
	b.Pending = false
	putWAFBinding(&terminal, b)
	terminal.Jobs[len(terminal.Jobs)-1].Status = "succeeded"
	terminal.AppliedVersion = terminal.Version
	terminal.Audit = append(terminal.Audit, Audit{JobID: job.ID, Actor: p.Actor, Action: wafOperation, Digest: job.Digest, Status: "succeeded", At: g.now(), Service: s.Name})
	for _, state := range []diskState{pending, desired, terminal} {
		if e = validateWAFState(state); e != nil {
			return Job{}, e
		}
		if e = stateCapacity(state); e != nil {
			return Job{}, e
		}
	}
	var prepared *forward
	uncertain := func(next diskState) (Job, error) {
		if prepared != nil {
			prepared.close()
			prepared = nil
		}
		g.wafRestartLocked[s.Name] = true
		g.fence(next)
		g.stopWAFServiceLocked(s.Name)
		return Job{}, fail("outcome_unknown")
	}
	if !g.wafLedgerCapacityLocked(s.Name) {
		return Job{}, fail("capacity")
	}
	if e = g.recordWAFIntentLocked(job, a.review); e != nil {
		if e.Error() == "capacity" {
			return Job{}, e
		}
		return uncertain(pending)
	}
	if e = g.wafOwnerLocked(p, s.Name, true); e != nil || !g.planIdentityMatchesLocked(p, plan) || !g.now().Before(plan.Expires) {
		return uncertain(pending)
	}
	if e = g.writer.Save(pending); e != nil {
		return uncertain(pending)
	}
	g.state = pending
	g.cancelInvalidBackendPreflightsLocked()
	if e = g.wafOwnerLocked(p, s.Name, true); e != nil || !g.planIdentityMatchesLocked(p, plan) || !g.now().Before(plan.Expires) {
		return uncertain(pending)
	}
	if e = g.writer.Save(desired); e != nil {
		return uncertain(desired)
	}
	g.state = desired
	g.cancelInvalidBackendPreflightsLocked()
	if e = g.wafOwnerLocked(p, s.Name, true); e != nil || !g.planIdentityMatchesLocked(p, plan) || !g.now().Before(plan.Expires) {
		return uncertain(desired)
	}
	if s.Enabled && g.forwards[s.Name] == nil {
		if g.wafPreparing == nil {
			g.wafPreparing = map[string]*waf.Engine{}
		}
		g.wafPreparing[s.Name] = engine
		candidate := engine
		prepared, e = g.prepareForward(s)
		delete(g.wafPreparing, s.Name)
		if engine != nil {
			delete(g.wafStages, a.stageID)
			engine = nil
		}
		if e != nil {
			if candidate != nil {
				_ = candidate.Close()
			}
			return uncertain(desired)
		}
	}
	if e = g.writer.Save(terminal); e != nil {
		return uncertain(terminal)
	}
	if e = g.wafOwnerLocked(p, s.Name, true); e != nil || !g.planIdentityMatchesLocked(p, plan) || !g.now().Before(plan.Expires) {
		return uncertain(terminal)
	}
	g.state = terminal
	if f := g.forwards[s.Name]; f != nil {
		var next *wafRuntime
		if engine != nil {
			next = &wafRuntime{engine: engine}
		}
		old := f.waf.Swap(next)
		if old != nil && old.engine != nil {
			_ = old.engine.Close()
		}
		if engine != nil {
			delete(g.wafStages, a.stageID)
			engine = nil
		}
	}
	delete(g.wafRestartLocked, s.Name)
	if prepared != nil {
		g.forwards[s.Name] = prepared
		g.runtime[s.Name] = "listening"
		prepared.start()
		prepared = nil
		g.syncHTTPListenersLocked()
	}
	g.cancelInvalidBackendPreflightsLocked()
	if a.stageID != "" {
		if st, ok := g.wafStages[a.stageID]; ok {
			_ = st.engine.Close()
			delete(g.wafStages, a.stageID)
		}
	}
	return g.publicWAFJob(terminal.Jobs[len(terminal.Jobs)-1]), nil
}
func (g *Gateway) publicWAFJob(j Job) Job {
	j = cloneJob(j)
	j.Key = ""
	j.Actor = g.pseudonym("actor", j.Actor)
	return j
}
func (g *Gateway) CancelWAF(p Principal, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	plan, ok := g.plans[id]
	if !ok || plan.Operation != wafOperation {
		return fail("plan_missing")
	}
	if e := g.wafOwnerLocked(p, plan.After.Name, true); e != nil {
		return e
	}
	if !g.planIdentityMatchesLocked(p, plan) {
		return fail("approval_binding")
	}
	for _, j := range g.state.Jobs {
		if j.PlanID == id {
			return fail("approval_consumed")
		}
	}
	plan.Cancelled = true
	g.plans[id] = plan
	if a, ok := g.wafApprovals[id]; ok {
		if st, ok := g.wafStages[a.stageID]; ok {
			_ = st.engine.Close()
			delete(g.wafStages, a.stageID)
		}
	}
	return nil
}
func (g *Gateway) ReadWAFReceipt(p Principal, id string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, false); e != nil {
		return Job{}, e
	}
	for _, j := range g.state.Jobs {
		if j.ID == id && j.Operation == wafOperation {
			if e := g.wafOwnerLocked(p, j.Service, false); e != nil {
				return Job{}, e
			}
			return g.publicWAFJob(j), nil
		}
	}
	return Job{}, fail("waf_missing")
}
