package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

const webdavReaderGrantOperation = "webdav.grant_reader"

func webdavOwnerReceiptOperation(op string) bool {
	return op == webdavInitializeOperation || op == webdavReaderGrantOperation
}

// This can only attach a new read-only identity to the exact registered writer
// of the currently selected, stopped resource. There is deliberately no active
// credential runtime and this transaction never stages any business password.
func (g *Gateway) webdavReaderGrantTargetLocked(p Principal, resource, service, username, writer string) (webdavResourceGuard, WebDAVSubjectBinding, error) {
	if !validBusinessAuthUsername(username) || !validBusinessAuthUsername(writer) || username == writer {
		return webdavResourceGuard{}, WebDAVSubjectBinding{}, fail("webdav_subject_invalid")
	}
	if g.forwards[service] != nil || g.businessAuthRuntimes[service] != nil {
		return webdavResourceGuard{}, WebDAVSubjectBinding{}, fail("webdav_reader_requires_stop")
	}
	found := false
	for _, s := range g.state.Services {
		if s.Name != service {
			continue
		}
		if s.Kind != "webdav" || s.WebDAV == nil || s.WebDAV.ResourceID != resource {
			return webdavResourceGuard{}, WebDAVSubjectBinding{}, fail("webdav_conflict")
		}
		if s.Enabled {
			return webdavResourceGuard{}, WebDAVSubjectBinding{}, fail("webdav_reader_requires_stop")
		}
		found = true
		break
	}
	if !found {
		return webdavResourceGuard{}, WebDAVSubjectBinding{}, fail("webdav_conflict")
	}
	guard, ok := g.webdavGuardLocked(resource, service)
	if !ok || guard.OwnerID != p.Actor || len(guard.Subjects) >= 8 {
		return webdavResourceGuard{}, WebDAVSubjectBinding{}, fail("webdav_conflict")
	}
	// Do not adopt an existing username from a retained resource or recycle a
	// retired username after credential removal. Existing guards remain intact.
	for _, candidate := range g.state.WebDAVResources {
		if candidate.Service == service {
			for _, row := range candidate.Subjects {
				if row.Username == username {
					return webdavResourceGuard{}, WebDAVSubjectBinding{}, fail("webdav_subject_invalid")
				}
			}
		}
	}
	for _, row := range guard.Subjects {
		if row.Username == writer && row.ReadOnlyFor == "" && !row.Retired {
			return guard, row, nil
		}
	}
	return webdavResourceGuard{}, WebDAVSubjectBinding{}, fail("webdav_subject_invalid")
}

func (g *Gateway) PreviewWebDAVReaderGrant(p Principal, resource, service string, version uint64, reader WebDAVReaderAlias) (WebDAVInitPlan, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.fileInitializationAuthorityLocked(p); e != nil {
		return WebDAVInitPlan{}, e
	}
	// The reserved snapshot suffix belongs exclusively to emergency stops.
	if len(g.state.Snapshots) >= ordinarySnapshotLimit {
		return WebDAVInitPlan{}, fail("webdav_busy")
	}
	if version != g.state.Version || version >= configurationMaxVersion {
		return WebDAVInitPlan{}, fail("webdav_conflict")
	}
	guard, writer, e := g.webdavReaderGrantTargetLocked(p, resource, service, reader.Username, reader.Owner)
	if e != nil {
		return WebDAVInitPlan{}, e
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
	plan := WebDAVInitPlan{Limits: guard.Limits, ID: NewID(), Operation: webdavReaderGrantOperation,
		Version: version, IdentityVersion: g.state.Identity.Version(), ResourceID: resource, Service: service,
		Subjects:    []WebDAVSubjectBinding{writer, {Username: reader.Username, SubjectID: "davsub-" + NewID()[:32], ReadOnlyFor: writer.Username}},
		SchemaFloor: webdavFeatureSchema, ExpiresAt: now.Add(2 * time.Minute)}
	if p.authority.expires.Before(plan.ExpiresAt) {
		plan.ExpiresAt = p.authority.expires.UTC()
	}
	raw, _ := json.Marshal(plan)
	sum := sha256.Sum256(raw)
	plan.Digest = hex.EncodeToString(sum[:])
	if g.webdavInitializationPlans == nil {
		g.webdavInitializationPlans = map[string]webdavInitializationApproval{}
	}
	saved := plan
	saved.Subjects = append([]WebDAVSubjectBinding(nil), plan.Subjects...)
	g.webdavInitializationPlans[plan.ID] = webdavInitializationApproval{saved, p}
	return plan, nil
}

func (g *Gateway) ExecuteWebDAVReaderGrant(p Principal, id, digest, key string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.fileInitializationAuthorityLocked(p); e != nil {
		return Job{}, e
	}
	if !validWOLHex(id, 48) || !validWOLHex(digest, 64) || !strings.HasPrefix(key, "k-") || !validWOLHex(strings.TrimPrefix(key, "k-"), 32) {
		return Job{}, fail("webdav_invalid")
	}
	index := p.Actor + ":" + key
	// A consumed grant can be inspected only through the same owner receipt;
	// no retry, new session, or idempotency-key reuse can publish a grant.
	if g.state.Keys[index] != "" {
		return Job{}, fail("webdav_conflict")
	}
	a, ok := g.webdavInitializationPlans[id]
	plan := a.plan
	if !ok || plan.Operation != webdavReaderGrantOperation || digest != plan.Digest ||
		!sameAccountPrincipal(a.principal, p) || !g.now().Before(plan.ExpiresAt) ||
		plan.Version != g.state.Version || plan.IdentityVersion != g.state.Identity.Version() ||
		len(plan.Subjects) != 2 || plan.Version >= configurationMaxVersion {
		return Job{}, fail("webdav_conflict")
	}
	if len(g.state.Snapshots) >= ordinarySnapshotLimit {
		return Job{}, fail("webdav_busy")
	}
	reader := plan.Subjects[1]
	guard, writer, e := g.webdavReaderGrantTargetLocked(p, plan.ResourceID, plan.Service, reader.Username, reader.ReadOnlyFor)
	if e != nil {
		return Job{}, e
	}
	if writer != plan.Subjects[0] {
		return Job{}, fail("webdav_conflict")
	}
	if len(g.state.Jobs) >= 10000 || len(g.state.Keys) >= 10000 || len(g.state.Audit) >= 20000 {
		return Job{}, fail("webdav_busy")
	}
	// One atomic state write publishes both the binding and its exact receipt.
	// No private directory or credentials are created or changed here.
	next := clone(g.state)
	guard.Schema = 2
	guard.Subjects = append(append([]WebDAVSubjectBinding(nil), guard.Subjects...), reader)
	next.WebDAVResources[guard.ResourceID] = guard
	job := Job{Operation: plan.Operation, Service: plan.Service, PlanID: id, ID: NewID(), Actor: p.Actor,
		Digest: digest, Status: "succeeded", Version: plan.Version, At: g.now().UTC()}
	next.Jobs = append(next.Jobs, job)
	next.Keys[index] = job.ID
	next.Audit = append(next.Audit, Audit{JobID: job.ID, Actor: p.Actor, Action: job.Operation, Digest: digest, Status: "succeeded", Service: job.Service, At: job.At})
	next.Version++
	if next.AppliedVersion == g.state.Version {
		next.AppliedVersion = next.Version
	}
	if e = stateCapacity(next); e != nil {
		return Job{}, e
	}
	delete(g.webdavInitializationPlans, id)
	if e = g.writer.Save(next); e != nil {
		g.fence(next)
		return Job{}, fail("webdav_storage_uncertain")
	}
	g.state = next
	// Previous credential stages were derived from the old version and cannot
	// supply a password or implicitly activate this newly registered identity.
	g.pruneBusinessAuthStagesLocked()
	return g.publicFileInitializationJob(job), nil
}
