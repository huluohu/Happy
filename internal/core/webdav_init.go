package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/webdavservice"
	"os"
	"reflect"
	"strings"
	"time"
)

type WebDAVInitPlan struct {
	Limits          webdavservice.Limits   `json:"limits"`
	ID              string                 `json:"id"`
	Operation       string                 `json:"operation"`
	Version         uint64                 `json:"version"`
	IdentityVersion uint64                 `json:"identityVersion"`
	ResourceID      string                 `json:"resourceID"`
	Service         string                 `json:"service"`
	Subjects        []WebDAVSubjectBinding `json:"subjects"`
	SchemaFloor     int                    `json:"schemaFloor"`
	ExpiresAt       time.Time              `json:"expiresAt"`
	Digest          string                 `json:"digest"`
}
type webdavInitializationApproval struct {
	plan      WebDAVInitPlan
	principal Principal
}

// WebDAVReaderAlias is a distinct business credential bound read-only to
// the named writable account on this new resource, not to all service data.
type WebDAVReaderAlias struct {
	Username string `json:"username"`
	Owner    string `json:"owner"`
}

func (g *Gateway) PreviewWebDAVInitialization(p Principal, service string, version uint64, users []string) (WebDAVInitPlan, error) {
	return g.PreviewWebDAVInitializationWithReaders(p, service, version, users, nil)
}

func (g *Gateway) PreviewWebDAVInitializationWithReaders(p Principal, service string, version uint64, users []string, aliases []WebDAVReaderAlias) (WebDAVInitPlan, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.fileInitializationAuthorityLocked(p); e != nil {
		return WebDAVInitPlan{}, e
	}
	if g.closed || g.state.WriteBlocked || version != g.state.Version || !namePattern.MatchString(service) || !auditAccess(p, service) || len(users) < 1 || len(users)+len(aliases) > 8 || len(g.state.WebDAVResources) >= 16 {
		return WebDAVInitPlan{}, fail("webdav_conflict")
	}
	for _, guard := range g.state.WebDAVResources {
		if guard.Service == service && guard.Phase == "initializing" {
			return WebDAVInitPlan{}, fail("webdav_initialization_unconfirmed")
		}
	}
	now := g.now().UTC()
	for id, a := range g.webdavInitializationPlans {
		if !now.Before(a.plan.ExpiresAt) {
			delete(g.webdavInitializationPlans, id)
		}
	}
	if len(g.webdavInitializationPlans) >= 4 {
		return WebDAVInitPlan{}, fail("webdav_busy")
	}
	subjects := []WebDAVSubjectBinding{}
	seen := map[string]bool{}
	for _, u := range users {
		if !validBusinessAuthUsername(u) || seen[u] {
			return WebDAVInitPlan{}, fail("webdav_subject_invalid")
		}
		seen[u] = true
		subjects = append(subjects, WebDAVSubjectBinding{Username: u, SubjectID: "davsub-" + NewID()[:32]})
	}
	writers := make(map[string]bool, len(subjects))
	for _, sub := range subjects {
		writers[sub.Username] = true
	}
	for _, alias := range aliases {
		if !validBusinessAuthUsername(alias.Username) || seen[alias.Username] || !writers[alias.Owner] {
			return WebDAVInitPlan{}, fail("webdav_subject_invalid")
		}
		seen[alias.Username] = true
		subjects = append(subjects, WebDAVSubjectBinding{Username: alias.Username, SubjectID: "davsub-" + NewID()[:32], ReadOnlyFor: alias.Owner})
	}
	plan := WebDAVInitPlan{Limits: webdavservice.Limits{MaxFileBytes: 64 << 20, MaxTotalBytes: 256 << 20, MaxEntries: 1024}, ID: NewID(), Operation: webdavInitializeOperation, Version: version, IdentityVersion: g.state.Identity.Version(), ResourceID: "dav-" + NewID()[:32], Service: service, Subjects: subjects, SchemaFloor: webdavFeatureSchema, ExpiresAt: now.Add(2 * time.Minute)}
	if p.authority.expires.Before(plan.ExpiresAt) {
		plan.ExpiresAt = p.authority.expires.UTC()
	}
	parent, e := g.webdavParent()
	if e != nil {
		return WebDAVInitPlan{}, e
	}
	name, _ := webdavservice.PrivateDirectoryName(plan.ResourceID)
	_, e = parent.Lstat(name)
	parent.Close()
	if !os.IsNotExist(e) {
		return WebDAVInitPlan{}, fail("webdav_resource_unavailable")
	}
	raw, _ := json.Marshal(plan)
	sum := sha256.Sum256(raw)
	plan.Digest = hex.EncodeToString(sum[:])
	if g.webdavInitializationPlans == nil {
		g.webdavInitializationPlans = map[string]webdavInitializationApproval{}
	}
	saved := plan
	saved.Subjects = append([]WebDAVSubjectBinding(nil), subjects...)
	g.webdavInitializationPlans[plan.ID] = webdavInitializationApproval{saved, p}
	return plan, nil
}
func (g *Gateway) CancelWebDAVInitialization(p Principal, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.fileInitializationAuthorityLocked(p); e != nil {
		return e
	}
	a, ok := g.webdavInitializationPlans[id]
	if !ok || !sameAccountPrincipal(a.principal, p) {
		return fail("webdav_conflict")
	}
	delete(g.webdavInitializationPlans, id)
	return nil
}
func (g *Gateway) WebDAVInitializationReceipt(p Principal, id string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.fileInitializationAuthorityLocked(p); e != nil {
		return Job{}, e
	}
	for _, j := range g.state.Jobs {
		if webdavOwnerReceiptOperation(j.Operation) && j.PlanID == id && j.Actor == p.Actor {
			return g.publicFileInitializationJob(j), nil
		}
	}
	return Job{}, fail("webdav_not_found")
}
func (g *Gateway) ExecuteWebDAVInitialization(p Principal, id, key string) (Job, error) {
	g.mu.Lock()
	if e := g.fileInitializationAuthorityLocked(p); e != nil {
		g.mu.Unlock()
		return Job{}, e
	}
	if !validWOLHex(id, 48) || !strings.HasPrefix(key, "k-") || !validWOLHex(strings.TrimPrefix(key, "k-"), 32) {
		g.mu.Unlock()
		return Job{}, fail("webdav_invalid")
	}
	index := p.Actor + ":" + key
	used := g.state.Keys[index]
	for _, j := range g.state.Jobs {
		if j.ID == used || j.Operation == webdavInitializeOperation && j.PlanID == id {
			if j.Operation == webdavInitializeOperation && j.PlanID == id && j.Actor == p.Actor && j.ID == used {
				out := g.publicFileInitializationJob(j)
				g.mu.Unlock()
				return out, nil
			}
			g.mu.Unlock()
			return Job{}, fail("webdav_conflict")
		}
	}
	a, ok := g.webdavInitializationPlans[id]
	if !ok || a.plan.Operation != webdavInitializeOperation || used != "" || !sameAccountPrincipal(a.principal, p) || !g.now().Before(a.plan.ExpiresAt) || a.plan.Version != g.state.Version || a.plan.IdentityVersion != g.state.Identity.Version() || len(g.state.WebDAVResources) >= 16 {
		g.mu.Unlock()
		return Job{}, fail("webdav_conflict")
	}
	plan := a.plan
	job := Job{Operation: webdavInitializeOperation, Service: plan.Service, PlanID: id, ID: NewID(), Actor: p.Actor, Digest: plan.Digest, Status: "running", Version: g.state.Version, At: g.now().UTC()}
	guardSchema := 1
	for _, binding := range plan.Subjects {
		if binding.ReadOnlyFor != "" {
			guardSchema = 2
			break
		}
	}
	guard := webdavResourceGuard{Schema: guardSchema, ResourceID: plan.ResourceID, Service: plan.Service, OwnerID: p.Actor, IdentityEpoch: g.state.Identity.Epoch(), Phase: "initializing", PlanID: id, JobID: job.ID, Subjects: append([]WebDAVSubjectBinding(nil), plan.Subjects...), Limits: plan.Limits}
	next := clone(g.state)
	if next.Schema < webdavFeatureSchema {
		next.Schema = webdavFeatureSchema
	}
	if next.WebDAVResources == nil {
		next.WebDAVResources = webdavResourceRegistry{}
	}
	next.WebDAVResources[plan.ResourceID] = guard
	next.Jobs = append(next.Jobs, job)
	next.Keys[index] = job.ID
	if len(next.Jobs) > 10000 || len(next.Keys) > 10000 || len(next.Audit) >= 20000 {
		g.mu.Unlock()
		return Job{}, fail("storage_limit")
	}
	raw, e := json.Marshal(next)
	if e != nil || len(raw) > stateMaxBytes {
		g.mu.Unlock()
		return Job{}, fail("storage_limit")
	}
	delete(g.webdavInitializationPlans, id)
	if e = g.writer.Save(next); e != nil {
		g.fence(next)
		out := g.publicFileInitializationJob(g.fileInitializationJobLocked(job.ID))
		g.mu.Unlock()
		return out, fail("webdav_storage_uncertain")
	}
	g.state = next
	g.webdavInitializationWorkers.Add(1)
	create := g.webdavCreate
	if create == nil {
		create = func(parent *os.Root, id string, limits webdavservice.Limits) (*webdavservice.PrivateResources, error) {
			return webdavservice.CreatePrivateWithCustody(parent, id, limits, webdavNativeCustody)
		}
	}
	g.mu.Unlock()
	defer g.webdavInitializationWorkers.Done()
	parent, e := g.webdavParent()
	if e != nil {
		return g.finishWebDAVInitializationUnknown(job, guard)
	}
	r, e := create(parent, plan.ResourceID, guard.Limits)
	parent.Close()
	if e != nil {
		if r != nil {
			r.Close()
		}
		return g.finishWebDAVInitializationUnknown(job, guard)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	// The durable running guard is the admission point, exactly as for the
	// file-browser initializer. Logout does not revoke an already accepted job;
	// it never confers any business Access or bypasses later owner/epoch checks.
	current, exists := g.state.WebDAVResources[plan.ResourceID]
	if g.closed || g.state.WriteBlocked || !exists || !reflect.DeepEqual(current, guard) || g.state.Keys[index] != job.ID || !reflect.DeepEqual(g.fileInitializationJobLocked(job.ID), job) {
		r.Close()
		return g.finishWebDAVInitializationUnknownLocked(job, guard)
	}
	next = clone(g.state)
	terminal := job
	terminal.Status = "succeeded"
	ready := guard
	ready.Phase = "ready"
	next.WebDAVResources[plan.ResourceID] = ready
	for i := range next.Jobs {
		if next.Jobs[i].ID == job.ID {
			next.Jobs[i] = terminal
		}
	}
	next.Audit = append(next.Audit, Audit{JobID: job.ID, Actor: p.Actor, Action: webdavInitializeOperation, Digest: job.Digest, Status: "succeeded", Service: plan.Service, At: g.now().UTC()})
	if e = g.writer.Save(next); e != nil {
		r.Close()
		g.fence(next)
		return g.publicFileInitializationJob(g.fileInitializationJobLocked(job.ID)), fail("webdav_storage_uncertain")
	}
	g.state = next
	if g.webdavResources == nil {
		g.webdavResources = map[string]*webdavservice.PrivateResources{}
	}
	g.webdavResources[plan.ResourceID] = r
	return g.publicFileInitializationJob(terminal), nil
}

// A finished worker must not masquerade as a still-running background job.
// Retain its guard/root evidence and original key; unknown is read-only and is
// never an implicit retry/adoption/removal capability.
func (g *Gateway) finishWebDAVInitializationUnknown(job Job, guard webdavResourceGuard) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.finishWebDAVInitializationUnknownLocked(job, guard)
}
func (g *Gateway) finishWebDAVInitializationUnknownLocked(job Job, guard webdavResourceGuard) (Job, error) {
	current := g.fileInitializationJobLocked(job.ID)
	if g.state.WriteBlocked {
		return g.publicFileInitializationJob(current), fail("webdav_storage_uncertain")
	}
	saved, exists := g.state.WebDAVResources[guard.ResourceID]
	if !exists || !reflect.DeepEqual(saved, guard) || !reflect.DeepEqual(current, job) {
		return g.publicFileInitializationJob(current), fail("webdav_storage_uncertain")
	}
	next := clone(g.state)
	terminal := job
	terminal.Status = "unknown"
	terminal.Code = "initialization_unconfirmed"
	for i := range next.Jobs {
		if next.Jobs[i].ID == job.ID {
			next.Jobs[i] = terminal
		}
	}
	next.Audit = append(next.Audit, Audit{JobID: job.ID, Actor: job.Actor, Action: webdavInitializeOperation, Digest: job.Digest, Status: "unknown", Service: job.Service, At: g.now().UTC()})
	if len(next.Audit) > 20000 || g.writer.Save(next) != nil {
		g.fence(next)
		return g.publicFileInitializationJob(g.fileInitializationJobLocked(job.ID)), fail("webdav_storage_uncertain")
	}
	g.state = next
	return g.publicFileInitializationJob(terminal), fail("webdav_initialization_unconfirmed")
}
