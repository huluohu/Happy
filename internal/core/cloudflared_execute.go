package core

import (
	"context"
	"encoding/json"
	"happy.local/happy/internal/cloudflaredmanager"
	"strings"
	"time"
)

type cloudflaredChild interface {
	Stop(context.Context) error
	Exited() bool
}
type nativeCloudflaredChild struct{ *cloudflaredmanager.Process }

func (p nativeCloudflaredChild) Exited() bool { return p.Status().Exited }

type cloudflaredLaunch func(context.Context, cloudflaredmanager.Definition, cloudflaredmanager.Credential, []byte) (cloudflaredChild, error)
type cloudflaredRun struct {
	id        string
	principal Principal
	record    cloudflaredRecord
	version   uint64
	child     cloudflaredChild
	cancel    context.CancelFunc
}

func cloudflaredOperation(s string) bool {
	return s == cloudflaredPrepareOperation || s == cloudflaredStartOperation || s == cloudflaredStopOperation
}
func (g *Gateway) stopCloudflaredRunLocked(name string) {
	if g.cloudflared == nil || g.cloudflared.live == nil {
		return
	}
	l := g.cloudflared.live
	if r := l.runs[name]; r != nil {
		r.cancel()
		_ = r.child.Stop(context.Background())
		delete(l.runs, name)
	}
}
func (g *Gateway) ExecuteCloudflaredLive(ctx context.Context, p Principal, id, key string) (Job, error) {
	if ctx == nil || ctx.Err() != nil {
		return Job{}, fail("cloudflared_cancelled")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.cloudflaredLiveOwnerLocked(p); e != nil {
		return Job{}, e
	}
	if !validWOLHex(id, 48) || !strings.HasPrefix(key, "k-") || !validWOLHex(strings.TrimPrefix(key, "k-"), 32) {
		return Job{}, fail("cloudflared_invalid")
	}
	c := g.cloudflared
	if c == nil || c.live == nil {
		return Job{}, fail("cloudflared_unavailable")
	}
	l := c.live
	g.cloudflaredLivePruneLocked()
	index := p.Actor + ":" + key
	used := g.state.Keys[index]
	for _, j := range g.state.Jobs {
		if j.ID == used || cloudflaredOperation(j.Operation) && j.PlanID == id {
			if j.ID == used && j.PlanID == id && j.Actor == p.Actor && (j.Operation == cloudflaredStartOperation || j.Operation == cloudflaredStopOperation) {
				return g.publicFileInitializationJob(j), nil
			}
			return Job{}, fail("cloudflared_conflict")
		}
	}
	a, ok := l.plans[id]
	if !ok || !sameAccountPrincipal(a.principal, p) || used != "" {
		return Job{}, fail("cloudflared_conflict")
	}
	var credential cloudflaredmanager.Credential
	if a.review.Operation == cloudflaredStartOperation {
		if l.runs[a.record.Name] != nil {
			return Job{}, fail("cloudflared_conflict")
		}
		// The private resolver is bounded independently. No run exists until the
		// durable intent and final captured authority have both been checked.
		bound, cancel := context.WithTimeout(ctx, 3*time.Second)
		delete(l.plans, id) // single-use claim before releasing the lock
		g.cloudflaredWorkers.Add(1)
		stop := context.AfterFunc(c.ctx, cancel)
		g.mu.Unlock()
		raw, e := c.credentials.ResolveCloudflaredCredential(bound, a.record.Definition.TunnelID)
		stop()
		cancel()
		g.mu.Lock()
		g.cloudflaredWorkers.Done()
		if g.cloudflared != c || g.closed || g.state.Keys[index] != "" || l.runs[a.record.Name] != nil || a.review.Version != g.state.Version || a.review.ConfigVersion != g.cloudflaredVersionLocked() || a.review.IdentityVersion != g.state.Identity.Version() {
			clear(raw)
			return Job{}, fail("cloudflared_conflict")
		}
		defer clear(raw)
		if e != nil || cloudflaredCredentialHash(raw) != a.record.CredentialSHA256 || json.Unmarshal(raw, &credential) != nil {
			return Job{}, fail("cloudflared_credentials_unavailable")
		}
		if cloudflaredmanager.ValidateEdgeCA(l.trust) != nil {
			return Job{}, fail("cloudflared_trust_unavailable")
		}
	}
	if ctx.Err() != nil || g.cloudflaredLiveOwnerLocked(p) != nil || !g.now().Before(a.review.Expires) || g.cloudflaredLiveSourceLocked(a.record) != nil {
		return Job{}, fail("cloudflared_conflict")
	}
	job := Job{ID: NewID(), PlanID: id, Operation: a.review.Operation, Service: a.record.Name, Actor: p.Actor, Digest: a.review.Digest, Version: g.state.Version, At: g.now().UTC(), Status: "unknown", Code: "interrupted"}
	next := clone(g.state)
	next.Jobs = append(next.Jobs, job)
	next.Keys[index] = job.ID
	next.Audit = append(next.Audit, Audit{JobID: job.ID, Actor: p.Actor, Action: job.Operation, Digest: job.Digest, Status: "unknown", Service: job.Service, At: job.At})
	raw, e := json.Marshal(next)
	if e != nil || len(raw) > stateMaxBytes || len(next.Jobs) > 10000 || len(next.Keys) > 10000 || len(next.Audit) > 20000 || validateCloudflaredState(next) != nil {
		return Job{}, fail("cloudflared_limit")
	}
	delete(l.plans, id)
	if e = g.writer.Save(next); e != nil {
		g.fence(next)
		return g.publicFileInitializationJob(g.fileInitializationJobLocked(job.ID)), fail("cloudflared_storage_uncertain")
	}
	g.state = next
	// Save can consume the final lease. Never launch on the strength of a check
	// made before an arbitrary durable write.
	if g.cloudflaredLiveOwnerLocked(p) != nil || !g.now().Before(a.review.Expires) || g.cloudflaredLiveSourceLocked(a.record) != nil {
		return g.publicFileInitializationJob(job), fail("cloudflared_conflict")
	}
	if job.Operation == cloudflaredStopOperation {
		g.stopCloudflaredRunLocked(job.Service)
	} else {
		run, cancel := context.WithDeadline(c.ctx, p.authority.expires)
		child, err := l.launch(run, a.record.Definition, credential, l.trust)
		credential = cloudflaredmanager.Credential{}
		if err != nil {
			cancel()
			return g.publicFileInitializationJob(job), fail("cloudflared_launch_unavailable")
		}
		l.runs[job.Service] = &cloudflaredRun{job.ID, p, a.record, g.state.Version, child, cancel}
		if g.cloudflaredLiveOwnerLocked(p) != nil || !g.now().Before(a.review.Expires) || g.cloudflaredLiveSourceLocked(a.record) != nil {
			g.stopCloudflaredRunLocked(job.Service)
			return g.publicFileInitializationJob(job), fail("cloudflared_conflict")
		}
	}
	next = clone(g.state)
	for i := range next.Jobs {
		if next.Jobs[i].ID == job.ID {
			next.Jobs[i].Status = "succeeded"
			next.Jobs[i].Code = ""
			job = next.Jobs[i]
		}
	}
	next.Audit[len(next.Audit)-1].Status = "succeeded"
	if e = g.writer.Save(next); e != nil {
		g.fence(next)
		return g.publicFileInitializationJob(g.fileInitializationJobLocked(job.ID)), fail("cloudflared_storage_uncertain")
	}
	g.state = next
	g.cloudflaredLivePruneLocked()
	return g.publicFileInitializationJob(job), nil
}
