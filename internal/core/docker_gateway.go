package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/dockermanager"
	"happy.local/happy/internal/identity"
	"sync"
	"time"
)

type dockerPlan struct {
	review    DockerReview
	principal Principal
}
type dockerAccess struct {
	principal Principal
	cancel    context.CancelFunc
}
type dockerRun struct {
	plan   dockerPlan
	job    Job
	ctx    context.Context
	cancel context.CancelFunc
}
type dockerController struct {
	manager *dockermanager.Manager
	plans   map[string]*dockerPlan
	reads   map[*dockerAccess]bool
	active  map[string]*dockerRun
	ctx     context.Context
	cancel  context.CancelFunc
	workers sync.WaitGroup
}

// Admission runs against the locked decoded book before startup migration,
// credential creation or restoration of any saved listener. It performs no I/O.
func dockerManagerOwnerValid(m *dockermanager.Manager, book *identity.Book) bool {
	if m == nil || book == nil {
		return false
	}
	owner := m.Descriptor().OwnerID
	for _, a := range book.Accounts() {
		if a.ID == owner && a.Role == "owner" && !a.Scoped && !a.Disabled {
			return true
		}
	}
	return false
}
func (g *Gateway) ConfigureDocker(m *dockermanager.Manager) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.docker != nil || m == nil || g.state.Identity == nil {
		return fail("docker_unavailable")
	}
	if !dockerManagerOwnerValid(m, g.state.Identity) {
		return fail("forbidden")
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &dockerController{manager: m, plans: map[string]*dockerPlan{}, reads: map[*dockerAccess]bool{}, active: map[string]*dockerRun{}, ctx: ctx, cancel: cancel}
	g.docker = c
	c.workers.Add(1)
	go func() {
		defer c.workers.Done()
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				g.mu.Lock()
				g.refreshDockerLocked()
				g.mu.Unlock()
			}
		}
	}()
	return nil
}
func (g *Gateway) dockerOwnerLocked(p Principal, write bool) error {
	if e := g.authorizeLocked(p, write); e != nil {
		return e
	}
	if g.state.Identity == nil || !auditFullAccess(p) || !g.liveAuthorityLocked(p) || !p.authority.issued {
		return fail("forbidden")
	}
	return nil
}
func (g *Gateway) dockerVersionLocked() uint64 {
	if g.state.Docker == nil {
		return 0
	}
	return g.state.Docker.Version
}
func (g *Gateway) dockerUnknownLocked() bool {
	for _, j := range g.state.Jobs {
		if dockerOperation(j.Operation) && j.Status == "unknown" {
			return true
		}
	}
	return false
}
func (g *Gateway) dockerPlanLiveLocked(p *dockerPlan) bool {
	return p != nil && g.dockerOwnerLocked(p.principal, true) == nil && g.now().Before(p.review.Expires) && p.review.Version == g.dockerVersionLocked() && p.review.ConfigVersion == g.state.Version && p.review.IdentityVersion == g.state.Identity.Version()
}
func (g *Gateway) dockerRunLiveLocked(r *dockerRun) bool {
	return r != nil && r.ctx.Err() == nil && g.docker != nil && g.docker.active[r.job.ID] == r && g.dockerOwnerLocked(r.plan.principal, true) == nil && g.now().Before(r.plan.review.Expires) && r.plan.review.Version+1 == g.dockerVersionLocked() && r.plan.review.ConfigVersion == g.state.Version && r.plan.review.IdentityVersion == g.state.Identity.Version()
}
func (g *Gateway) refreshDockerLocked() {
	c := g.docker
	if c == nil {
		return
	}
	for id, p := range c.plans {
		if !g.dockerPlanLiveLocked(p) {
			delete(c.plans, id)
		}
	}
	for a := range c.reads {
		if g.dockerOwnerLocked(a.principal, false) != nil {
			a.cancel()
		}
	}
	for _, r := range c.active {
		if !g.dockerRunLiveLocked(r) {
			r.cancel()
		}
	}
}
func (g *Gateway) closeDockerLocked() {
	if g.docker == nil {
		return
	}
	g.docker.cancel()
	clear(g.docker.plans)
	for a := range g.docker.reads {
		a.cancel()
	}
	for _, r := range g.docker.active {
		r.cancel()
	}
}
func (g *Gateway) InspectDocker(ctx context.Context, p Principal, target string) (dockermanager.Snapshot, error) {
	return readOwnedDocker(g, ctx, p, target, (*dockermanager.Manager).Observe)
}

func (g *Gateway) SampleDockerResources(ctx context.Context, p Principal, target string) (dockermanager.ResourceSample, error) {
	return readOwnedDocker(g, ctx, p, target, (*dockermanager.Manager).ResourceSample)
}

func readOwnedDocker[T any](g *Gateway, ctx context.Context, p Principal, target string, read func(*dockermanager.Manager, context.Context, string) (T, error)) (T, error) {
	var empty T
	g.mu.Lock()
	if e := g.dockerOwnerLocked(p, false); e != nil {
		g.mu.Unlock()
		return empty, e
	}
	c := g.docker
	if c == nil || c.manager.Descriptor().OwnerID != p.Actor {
		g.mu.Unlock()
		return empty, fail("docker_unavailable")
	}
	lease, cancel := context.WithCancel(ctx)
	a := &dockerAccess{p, cancel}
	c.reads[a] = true
	c.workers.Add(1)
	g.mu.Unlock()
	defer c.workers.Done()
	defer cancel()
	snapshot, e := read(c.manager, lease, target)
	g.mu.Lock()
	delete(c.reads, a)
	if e == nil && (g.dockerOwnerLocked(p, false) != nil || lease.Err() != nil || g.docker != c) {
		e = fail("unauthorized")
	}
	g.mu.Unlock()
	if e != nil {
		return empty, fail("docker_unavailable")
	}
	return snapshot, nil
}
func (g *Gateway) DockerStatus(p Principal) (DockerStatus, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.dockerOwnerLocked(p, false); e != nil {
		return DockerStatus{}, e
	}
	out := DockerStatus{Version: g.dockerVersionLocked(), Runtime: "restart_locked", Blocked: g.dockerUnknownLocked(), Receipts: []DockerReceipt{}}
	if g.docker != nil && g.docker.manager.Descriptor().OwnerID == p.Actor {
		d := g.docker.manager.Descriptor()
		out.Available = true
		out.Descriptor = &d
		out.Runtime = "configured_not_observed"
	}
	if g.state.Docker != nil {
		for _, r := range g.state.Docker.Records {
			if r.OwnerID == p.Actor && r.IdentityEpoch == p.IdentityEpoch {
				if j, ok := g.dockerJobLocked(r.JobID); ok {
					out.Receipts = append(out.Receipts, g.dockerReceiptLocked(r, j))
				}
			}
		}
	}
	return out, nil
}
func (g *Gateway) PreviewDocker(ctx context.Context, p Principal, d DockerDraft) (DockerReview, error) {
	g.mu.Lock()
	if e := g.dockerOwnerLocked(p, true); e != nil {
		g.mu.Unlock()
		return DockerReview{}, e
	}
	if g.docker == nil || g.docker.manager.Descriptor().OwnerID != p.Actor {
		g.mu.Unlock()
		return DockerReview{}, fail("docker_unavailable")
	}
	g.refreshDockerLocked()
	if !dockerOperation(d.Operation) || !namePattern.MatchString(d.Target) || d.Version != g.dockerVersionLocked() {
		g.mu.Unlock()
		return DockerReview{}, fail("docker_invalid")
	}
	if g.dockerUnknownLocked() {
		g.mu.Unlock()
		return DockerReview{}, fail("docker_recovery_required")
	}
	if len(g.docker.plans) >= 4 || len(g.docker.active) > 0 || d.Version >= configurationMaxVersion || g.state.Docker != nil && len(g.state.Docker.Records) >= 64 {
		g.mu.Unlock()
		return DockerReview{}, fail("capacity")
	}
	main, identity := g.state.Version, g.state.Identity.Version()
	g.mu.Unlock()
	before, e := g.InspectDocker(ctx, p, d.Target)
	if e != nil {
		return DockerReview{}, e
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e = g.dockerOwnerLocked(p, true); e != nil {
		return DockerReview{}, e
	}
	if ctx.Err() != nil || main != g.state.Version || identity != g.state.Identity.Version() || d.Version != g.dockerVersionLocked() || len(g.docker.plans) >= 4 || len(g.docker.active) > 0 || g.dockerUnknownLocked() || before.Running == (d.Operation == dockerStartOperation) {
		return DockerReview{}, fail("docker_conflict")
	}
	expires := g.now().UTC().Add(2 * time.Minute)
	if p.authority.expires.Before(expires) {
		expires = p.authority.expires.UTC()
	}
	review := DockerReview{ID: NewID(), Operation: d.Operation, Target: d.Target, Version: d.Version, ConfigVersion: main, IdentityVersion: identity, Expires: expires, Before: before, DesiredRunning: d.Operation == dockerStartOperation, StopSeconds: 3}
	review.Digest = dockerHash(review)
	g.docker.plans[review.ID] = &dockerPlan{review: review, principal: p}
	return review, nil
}
func dockerHash(v any) string {
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func (g *Gateway) dockerJobLocked(id string) (Job, bool) {
	for _, j := range g.state.Jobs {
		if j.ID == id {
			return j, true
		}
	}
	return Job{}, false
}
func (g *Gateway) dockerIdempotentLocked(p Principal, id, digest, key string) (Job, bool, error) {
	if jobID, ok := g.state.Keys[p.Actor+":"+key]; ok {
		j, found := g.dockerJobLocked(jobID)
		if !found || !dockerOperation(j.Operation) || j.Actor != p.Actor || j.PlanID != id || j.Digest != digest {
			return Job{}, true, fail("idempotency_conflict")
		}
		j = cloneJob(j)
		j.Key = ""
		return j, true, nil
	}
	return Job{}, false, nil
}
func (g *Gateway) ExecuteDocker(ctx context.Context, p Principal, id, digest, key string) (Job, error) {
	g.mu.Lock()
	if e := g.dockerOwnerLocked(p, true); e != nil {
		g.mu.Unlock()
		return Job{}, e
	}
	if len(key) < 3 || len(key) > 128 {
		g.mu.Unlock()
		return Job{}, fail("invalid_key")
	}
	if j, ok, e := g.dockerIdempotentLocked(p, id, digest, key); ok {
		g.mu.Unlock()
		return j, e
	}
	if g.docker == nil {
		g.mu.Unlock()
		return Job{}, fail("docker_unavailable")
	}
	plan := g.docker.plans[id]
	if plan == nil || digest != plan.review.Digest || !sameAccountPrincipal(plan.principal, p) || !g.dockerPlanLiveLocked(plan) || g.dockerUnknownLocked() || len(g.docker.active) > 0 {
		g.mu.Unlock()
		return Job{}, fail("approval_binding")
	}
	g.mu.Unlock()
	current, e := g.InspectDocker(ctx, p, plan.review.Target)
	if e != nil {
		return Job{}, e
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e = g.dockerOwnerLocked(p, true); e != nil {
		return Job{}, e
	}
	if j, ok, e := g.dockerIdempotentLocked(p, id, digest, key); ok {
		return j, e
	}
	if ctx.Err() != nil || g.docker.plans[id] != plan || !g.dockerPlanLiveLocked(plan) || g.dockerUnknownLocked() || len(g.docker.active) > 0 || !dockerSameScope(current, plan.review.Before) || current.StateSHA256 != plan.review.Before.StateSHA256 || current.Running != plan.review.Before.Running {
		return Job{}, fail("approval_binding")
	}
	next := clone(g.state)
	if next.Docker == nil {
		next.Docker = &dockerDisk{Records: []dockerRecord{}}
	}
	if next.Docker.Version >= configurationMaxVersion || len(next.Docker.Records) >= 64 {
		return Job{}, fail("capacity")
	}
	next.Docker.Version++
	job := Job{ID: NewID(), PlanID: id, Actor: p.Actor, Key: key, Digest: digest, Operation: plan.review.Operation, Service: plan.review.Target, Version: plan.review.ConfigVersion, Status: "running", At: g.now().UTC()}
	next.Jobs = append(next.Jobs, job)
	next.Keys[p.Actor+":"+key] = job.ID
	next.Docker.Records = append(next.Docker.Records, dockerRecord{OwnerID: p.Actor, IdentityEpoch: p.IdentityEpoch, PlanID: id, Digest: digest, JobID: job.ID, Operation: job.Operation, Revision: next.Docker.Version, ConfigVersion: job.Version, Before: plan.review.Before})
	raiseStateFeatureSchema(&next)
	if e = stateCapacity(next); e != nil {
		return Job{}, e
	}
	if e = g.writer.Save(next); e != nil {
		g.fence(next)
		job.Status = "unknown"
		job.Code = "persistence_uncertain"
		job.Key = ""
		return job, fail("outcome_unknown")
	}
	g.state = next
	delete(g.docker.plans, id)
	life, cancel := context.WithDeadline(g.docker.ctx, plan.review.Expires)
	run := &dockerRun{plan: *plan, job: job, ctx: life, cancel: cancel}
	g.docker.active[job.ID] = run
	g.docker.workers.Add(1)
	go g.runDocker(run)
	job.Key = ""
	return job, nil
}
func (g *Gateway) runDocker(r *dockerRun) {
	defer g.docker.workers.Done()
	defer r.cancel()
	out, e := g.docker.manager.Apply(r.ctx, r.plan.review.Before, r.job.Operation, func() error {
		g.mu.Lock()
		defer g.mu.Unlock()
		if !g.dockerRunLiveLocked(r) {
			return fail("unauthorized")
		}
		return nil
	})
	g.mu.Lock()
	defer g.mu.Unlock()
	live := g.dockerRunLiveLocked(r)
	delete(g.docker.active, r.job.ID)
	if g.state.WriteBlocked {
		return
	}
	status, code := "succeeded", ""
	if e != nil || !out.Verified || !live {
		if out.Dispatched {
			status, code = "unknown", "docker_outcome_unknown"
		} else {
			status, code = "failed", "docker_preflight_denied"
			if r.ctx.Err() != nil {
				code = "docker_cancelled"
			}
		}
	}
	next := clone(g.state)
	for i := range next.Jobs {
		if next.Jobs[i].ID == r.job.ID {
			next.Jobs[i].Status = status
			next.Jobs[i].Code = code
		}
	}
	if out.Verified {
		for i := range next.Docker.Records {
			if next.Docker.Records[i].JobID == r.job.ID {
				after := out.After
				next.Docker.Records[i].After = &after
			}
		}
	}
	next.Audit = append(next.Audit, Audit{At: g.now().UTC(), Actor: r.job.Actor, JobID: r.job.ID, Digest: r.job.Digest, Action: r.job.Operation, Service: r.job.Service, Status: status})
	if stateCapacity(next) != nil || g.writer.Save(next) != nil {
		g.fence(next)
		return
	}
	g.state = next
}
func (g *Gateway) CancelDocker(p Principal, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.dockerOwnerLocked(p, true); e != nil {
		return e
	}
	if g.docker == nil {
		return fail("docker_unavailable")
	}
	if plan := g.docker.plans[id]; plan != nil {
		if !sameAccountPrincipal(plan.principal, p) {
			return fail("forbidden")
		}
		delete(g.docker.plans, id)
		return nil
	}
	for _, run := range g.docker.active {
		if run.job.PlanID == id {
			if !sameAccountPrincipal(run.plan.principal, p) {
				return fail("forbidden")
			}
			run.cancel()
			return nil
		}
	}
	return fail("plan_missing")
}
func (g *Gateway) dockerReceiptLocked(r dockerRecord, j Job) DockerReceipt {
	j = cloneJob(j)
	j.Key = ""
	out := DockerReceipt{Job: j, Target: r.Before.Target, ModuleVersion: r.Revision, Before: r.Before}
	if r.After != nil {
		after := *r.After
		out.After = &after
	}
	return out
}
func (g *Gateway) DockerReceipt(p Principal, id, digest string) (DockerReceipt, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.dockerOwnerLocked(p, false); e != nil {
		return DockerReceipt{}, e
	}
	if !validWOLHex(id, 48) || !validWOLHex(digest, 64) {
		return DockerReceipt{}, fail("docker_invalid")
	}
	if g.state.Docker == nil {
		return DockerReceipt{}, fail("plan_missing")
	}
	var result *DockerReceipt
	for _, r := range g.state.Docker.Records {
		if r.PlanID == id && r.Digest == digest && r.OwnerID == p.Actor && r.IdentityEpoch == p.IdentityEpoch {
			j, ok := g.dockerJobLocked(r.JobID)
			if !ok || result != nil {
				return DockerReceipt{}, fail("docker_receipt_invalid")
			}
			value := g.dockerReceiptLocked(r, j)
			result = &value
		}
	}
	if result == nil {
		return DockerReceipt{}, fail("plan_missing")
	}
	return *result, nil
}
