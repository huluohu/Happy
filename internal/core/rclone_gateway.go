package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/rclonemanager"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const rcloneFeatureSchema = 23
const rcloneCopyOperation = "rclone.copy_private_file"

// RcloneInstallation is trusted startup provisioning, never an API request DTO.
// Product crypt is unavailable without a qualified credential-vault adapter.
type RcloneInstallation struct{ BinaryPath, SHA256, Provenance string }
type RcloneCopyRequest struct {
	Version        uint64                      `json:"version"`
	File           filebrowser.DownloadRequest `json:"file"`
	DestinationID  string                      `json:"destinationId,omitempty"`
	Filter         rclonemanager.Filter        `json:"filter"`
	BytesPerSecond int64                       `json:"bytesPerSecond,omitempty"`
}
type RcloneReview struct {
	ID              string             `json:"id"`
	Operation       string             `json:"operation"`
	Version         uint64             `json:"version"`
	IdentityVersion uint64             `json:"identityVersion"`
	File            filebrowser.Item   `json:"file"`
	Component       rclonemanager.Plan `json:"component"`
	Expires         time.Time          `json:"expires"`
	Digest          string             `json:"digest"`
}
type RcloneIntent struct {
	ComponentJobID  string           `json:"componentJobId"`
	ComponentPlanID string           `json:"componentPlanId"`
	ComponentDigest string           `json:"componentDigest"`
	Source          filebrowser.Item `json:"source"`
	DestinationID   string           `json:"destinationId"`
	ResultVerified  bool             `json:"resultVerified"`
}
type rcloneGuard struct {
	Directory       string `json:"directory"`
	ComponentSHA256 string `json:"componentSha256"`
}
type rcloneApproval struct {
	review              RcloneReview
	principal           Principal
	access              filebrowser.Access
	binding, key, phase string
	source, destination rclonemanager.ResourceRef
	newDestination      bool
}
type RcloneController struct {
	gateway *Gateway
	manager *rclonemanager.Manager
	guard   rcloneGuard
	entries map[string]*rcloneApproval // Gateway.mu; no second identity lock
	ctx     context.Context
	cancel  context.CancelFunc
}
type RcloneCapability struct {
	Available          bool                       `json:"available"`
	Component          rclonemanager.Capabilities `json:"component"`
	CryptAvailable     bool                       `json:"cryptAvailable"`
	CryptBlockedReason string                     `json:"cryptBlockedReason"`
}

func (g *Gateway) rcloneOwnerLocked(p Principal) error {
	if e := g.authorizeLocked(p, true); e != nil {
		return e
	}
	if g.state.Identity == nil || p.Role != "owner" || p.Scoped {
		return fail("rclone_forbidden")
	}
	if g.state.WriteBlocked {
		return fail("rclone_unknown")
	}
	return nil
}
func (g *Gateway) ConfigureRcloneComponent(ctx context.Context, install RcloneInstallation) error {
	g.mu.Lock()
	if g.closed || g.rclone != nil || g.rcloneOpening {
		g.mu.Unlock()
		return fail("rclone_unavailable")
	}
	g.rcloneOpening = true
	g.rcloneWorkers.Add(1)
	var guard rcloneGuard
	if g.state.Rclone != nil {
		guard = *g.state.Rclone
		if guard.ComponentSHA256 != install.SHA256 {
			g.rcloneOpening = false
			g.rcloneWorkers.Done()
			g.mu.Unlock()
			return fail("rclone_component_changed")
		}
	} else {
		guard = rcloneGuard{Directory: "rclone-" + NewID()[:32], ComponentSHA256: install.SHA256}
	}
	root := filepath.Join(filepath.Dir(g.path), guard.Directory)
	g.mu.Unlock()
	defer g.rcloneWorkers.Done()
	life, cancel := context.WithCancel(context.Background())
	c := &RcloneController{gateway: g, guard: guard, entries: map[string]*rcloneApproval{}, ctx: life, cancel: cancel}
	m, e := rclonemanager.Open(ctx, rclonemanager.Options{Root: root, BinaryPath: install.BinaryPath, BinarySHA256: install.SHA256, BinaryProvenance: install.Provenance, Authority: c, Journal: c})
	c.manager = m
	if e == nil {
		e = c.recoverCompanion(ctx)
	}
	g.mu.Lock()
	g.rcloneOpening = false
	if e == nil && !g.closed {
		g.rclone = c
		g.mu.Unlock()
		return nil
	}
	g.mu.Unlock()
	cancel()
	if m != nil {
		m.Close()
	}
	return fail("rclone_unavailable")
}
func (c *RcloneController) Context() context.Context { return c.ctx }
func (c *RcloneController) Check(ctx context.Context, digest, binding string) error {
	if ctx.Err() != nil || c.ctx.Err() != nil {
		return fail("rclone_authority")
	}
	g := c.gateway
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.rclone != nil && g.rclone != c {
		return fail("rclone_authority")
	}
	var a *rcloneApproval
	for _, v := range c.entries {
		if v.binding == binding {
			a = v
			break
		}
	}
	if a == nil || g.rcloneOwnerLocked(a.principal) != nil || a.access.Context().Err() != nil || a.review.Version != g.state.Version || a.review.IdentityVersion != g.state.Identity.Version() || !g.now().Before(a.review.Expires) {
		return fail("rclone_authority")
	}
	if digest != "" && (digest != a.review.Component.Digest || (a.phase != "approved" && a.phase != "running" && a.phase != "observe")) {
		return fail("rclone_authority")
	}
	return nil
}
func (g *Gateway) RcloneCapability(p Principal) (RcloneCapability, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.rcloneOwnerLocked(p); e != nil {
		return RcloneCapability{}, e
	}
	v := RcloneCapability{CryptBlockedReason: "qualified_vault_unavailable"}
	if g.rclone != nil {
		v.Available = true
		v.Component = g.rclone.manager.Discover()
	}
	return v, nil
}
func cloneRcloneReview(v RcloneReview) RcloneReview {
	v.Component.Request.Filter.Include = append([]string(nil), v.Component.Request.Filter.Include...)
	v.Component.Request.Filter.Exclude = append([]string(nil), v.Component.Request.Filter.Exclude...)
	return v
}
func (g *Gateway) PreviewRcloneCopy(ctx context.Context, p Principal, r RcloneCopyRequest) (RcloneReview, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	g.mu.Lock()
	if e := g.rcloneOwnerLocked(p); e != nil {
		g.mu.Unlock()
		return RcloneReview{}, e
	}
	c := g.rclone
	if c == nil || r.Version != g.state.Version || len(c.entries) >= 4 || len(g.state.Jobs) >= 10000 {
		g.mu.Unlock()
		return RcloneReview{}, fail("rclone_unavailable")
	}
	if r.DestinationID != "" && !g.rcloneDestinationOwnedLocked(p, r.DestinationID) {
		g.mu.Unlock()
		return RcloneReview{}, fail("rclone_forbidden")
	}
	version, iv := g.state.Version, g.state.Identity.Version()
	g.rcloneWorkers.Add(1)
	g.mu.Unlock()
	defer g.rcloneWorkers.Done()
	a, e := g.AcquireFileAccess(p)
	if e != nil {
		return RcloneReview{}, e
	}
	stopAccess := context.AfterFunc(a.Context(), cancel)
	defer stopAccess()
	keep := false
	defer func() {
		if !keep {
			a.Close()
		}
	}()
	store, e := g.currentFileBrowser()
	if e != nil {
		return RcloneReview{}, e
	}
	item, e := store.DownloadItem(a, r.File)
	if e != nil || item.Bytes > rclonemanager.MaxFileBytes {
		return RcloneReview{}, fail("rclone_source_changed")
	}
	var data bytes.Buffer
	if e = store.Download(ctx, a, r.File, &data); e != nil {
		return RcloneReview{}, e
	}
	source, e := c.manager.CreateResource()
	if e != nil {
		return RcloneReview{}, fail("rclone_unavailable")
	}
	destination := rclonemanager.ResourceRef{ID: r.DestinationID}
	fresh := destination.ID == ""
	if fresh {
		destination, e = c.manager.CreateResource()
		if e != nil {
			return RcloneReview{}, fail("rclone_unavailable")
		}
	}
	if e = c.manager.Import(source, item.Name, bytes.NewReader(data.Bytes())); e != nil {
		return RcloneReview{}, fail("rclone_source_invalid")
	}
	review := RcloneReview{ID: NewID(), Operation: rcloneCopyOperation, Version: version, IdentityVersion: iv, File: item, Expires: g.now().UTC().Add(2 * time.Minute)}
	if p.authority.expires.Before(review.Expires) {
		review.Expires = p.authority.expires.UTC()
	}
	entry := &rcloneApproval{review: review, principal: p, access: a, binding: NewID(), phase: "preview", source: source, destination: destination, newDestination: fresh}
	g.mu.Lock()
	if g.rcloneOwnerLocked(p) != nil || g.rclone != c || version != g.state.Version || iv != g.state.Identity.Version() || len(c.entries) >= 4 {
		g.mu.Unlock()
		return RcloneReview{}, fail("rclone_conflict")
	}
	c.entries[review.ID] = entry
	g.mu.Unlock()
	component, e := c.manager.Preview(ctx, rclonemanager.Request{Operation: rclonemanager.Copy, Source: source, Destination: destination, Filter: r.Filter, BytesPerSecond: r.BytesPerSecond}, entry.binding)
	if e != nil {
		g.mu.Lock()
		delete(c.entries, review.ID)
		g.mu.Unlock()
		return RcloneReview{}, fail("rclone_preview_failed")
	}
	review.Component = component
	if component.ExpiresAt.Before(review.Expires) {
		review.Expires = component.ExpiresAt
	}
	raw, _ := json.Marshal(review)
	sum := sha256.Sum256(raw)
	review.Digest = hex.EncodeToString(sum[:])
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.rcloneOwnerLocked(p) != nil || version != g.state.Version || iv != g.state.Identity.Version() || a.Context().Err() != nil {
		delete(c.entries, review.ID)
		return RcloneReview{}, fail("rclone_conflict")
	}
	entry.review = cloneRcloneReview(review)
	keep = true
	return cloneRcloneReview(review), nil
}
func (g *Gateway) rcloneDestinationOwnedLocked(p Principal, id string) bool {
	for _, j := range g.state.Jobs {
		if j.Operation == rcloneCopyOperation && j.Actor == p.Actor && j.Rclone != nil && j.Rclone.DestinationID == id && j.Status == "succeeded" {
			return true
		}
	}
	return false
}
func (g *Gateway) rcloneJobLocked(p Principal, id string) (Job, error) {
	if e := g.rcloneOwnerLocked(p); e != nil {
		return Job{}, e
	}
	for _, j := range g.state.Jobs {
		if j.ID == id && j.Operation == rcloneCopyOperation && j.Actor == p.Actor && j.Rclone != nil {
			return cloneJob(j), nil
		}
	}
	return Job{}, fail("rclone_not_found")
}
func (g *Gateway) publicRcloneJob(j Job) Job {
	j = cloneJob(j)
	j.Actor = g.pseudonym("actor", j.Actor)
	j.Key = ""
	return j
}
func (g *Gateway) ExecuteRcloneCopy(p Principal, id, key string) (Job, error) {
	g.mu.Lock()
	if e := g.rcloneOwnerLocked(p); e != nil {
		g.mu.Unlock()
		return Job{}, e
	}
	if !validWOLHex(id, 48) || !strings.HasPrefix(key, "k-") || !validWOLHex(strings.TrimPrefix(key, "k-"), 32) {
		g.mu.Unlock()
		return Job{}, fail("rclone_invalid")
	}
	index := p.Actor + ":" + key
	if jid, ok := g.state.Keys[index]; ok {
		j, e := g.rcloneJobLocked(p, jid)
		if e != nil || j.PlanID != id {
			g.mu.Unlock()
			return Job{}, fail("idempotency_conflict")
		}
		g.mu.Unlock()
		return g.publicRcloneJob(j), nil
	}
	for _, j := range g.state.Jobs {
		if j.PlanID == id {
			g.mu.Unlock()
			return Job{}, fail("approval_consumed")
		}
	}
	c := g.rclone
	if c == nil {
		g.mu.Unlock()
		return Job{}, fail("rclone_unavailable")
	}
	a := c.entries[id]
	if a == nil || a.phase != "preview" || !sameAccountPrincipal(a.principal, p) || a.review.Version != g.state.Version || a.review.IdentityVersion != g.state.Identity.Version() || !g.now().Before(a.review.Expires) {
		g.mu.Unlock()
		return Job{}, fail("approval_binding")
	}
	a.phase = "checking"
	g.mu.Unlock()
	store, e := g.currentFileBrowser()
	if e == nil {
		_, e = store.DownloadItem(a.access, filebrowser.DownloadRequest{FileID: a.review.File.ID, Revision: a.review.File.Revision, SHA256: a.review.File.SHA256})
	}
	if e != nil {
		g.mu.Lock()
		a.phase = "preview"
		g.mu.Unlock()
		return Job{}, fail("rclone_source_changed")
	}
	g.mu.Lock()
	if g.rcloneOwnerLocked(p) != nil || a.review.Version != g.state.Version || a.access.Context().Err() != nil {
		a.phase = "preview"
		g.mu.Unlock()
		return Job{}, fail("approval_binding")
	}
	a.phase = "approved"
	a.key = key
	g.mu.Unlock()
	// Only this core-owned call creates package approval. Never decode it from an API.
	internalKey := sha256.Sum256([]byte(index))
	_, e = c.manager.Execute(a.access.Context(), a.review.Component.ID, rclonemanager.Approval{Digest: a.review.Component.Digest, Binding: a.binding}, hex.EncodeToString(internalKey[:]))
	if e != nil {
		// A core claim can be durable even when the private pending write fails.
		// Never leave a phantom running receipt or redispatch that exact intent.
		g.mu.Lock()
		defer g.mu.Unlock()
		for _, j := range g.state.Jobs {
			if j.Operation == rcloneCopyOperation && j.PlanID == id && j.Actor == p.Actor {
				if j.Status == "running" && !g.state.WriteBlocked {
					next := clone(g.state)
					for i := range next.Jobs {
						if next.Jobs[i].ID == j.ID {
							next.Jobs[i].Status = "unknown"
							next.Jobs[i].Code = "rclone_outcome_unknown"
							j = next.Jobs[i]
						}
					}
					next.Audit = append(next.Audit, Audit{JobID: j.ID, Actor: j.Actor, Action: rcloneCopyOperation, Digest: j.Digest, Status: "unknown", At: g.now().UTC()})
					if g.writer.Save(next) != nil {
						g.fence(next)
					} else {
						g.state = next
					}
				}
				return g.publicRcloneJob(j), fail("rclone_unknown")
			}
		}
		return Job{}, fail("rclone_execution_failed")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, j := range g.state.Jobs {
		if j.PlanID == id && j.Actor == p.Actor {
			return g.publicRcloneJob(j), nil
		}
	}
	return Job{}, fail("rclone_unknown")
}
func (c *RcloneController) Claim(ctx context.Context, r rclonemanager.Receipt) error {
	g := c.gateway
	g.mu.Lock()
	defer g.mu.Unlock()
	var a *rcloneApproval
	for _, v := range c.entries {
		if v.review.Component.ID == r.Plan.ID {
			a = v
			break
		}
	}
	if a == nil || a.phase != "approved" || g.rcloneOwnerLocked(a.principal) != nil || a.access.Context().Err() != nil || a.review.Version != g.state.Version || a.review.Component.Digest != r.Plan.Digest || !g.now().Before(a.review.Expires) {
		return fail("approval_binding")
	}
	index := a.principal.Actor + ":" + a.key
	if _, exists := g.state.Keys[index]; exists {
		return fail("idempotency_conflict")
	}
	for _, old := range g.state.Jobs {
		if old.PlanID == a.review.ID {
			return fail("approval_consumed")
		}
	}
	intent := &RcloneIntent{ComponentJobID: r.JobID, ComponentPlanID: r.Plan.ID, ComponentDigest: r.Plan.Digest, Source: a.review.File, DestinationID: a.destination.ID}
	j := Job{Operation: rcloneCopyOperation, PlanID: a.review.ID, ID: NewID(), Actor: a.principal.Actor, Digest: a.review.Digest, Status: "running", Version: g.state.Version, At: g.now().UTC(), Rclone: intent}
	next := clone(g.state)
	guard := c.guard
	next.Rclone = &guard
	if next.Schema < rcloneFeatureSchema {
		next.Schema = rcloneFeatureSchema
	}
	next.Jobs = append(next.Jobs, j)
	next.Keys[index] = j.ID
	next.Audit = append(next.Audit, Audit{JobID: j.ID, Actor: j.Actor, Action: rcloneCopyOperation, Digest: j.Digest, Status: "running", At: j.At})
	if len(next.Jobs) > 10000 || len(next.Keys) > 10000 || len(next.Audit) > 19998 {
		return fail("capacity")
	}
	if e := stateCapacity(next); e != nil {
		return e
	}
	terminal := clone(next)
	terminal.Jobs[len(terminal.Jobs)-1].Status = "unknown"
	terminal.Jobs[len(terminal.Jobs)-1].Code = "persistence_uncertain"
	terminal.Audit = append(terminal.Audit, Audit{JobID: j.ID, Actor: j.Actor, Action: rcloneCopyOperation, Digest: j.Digest, Status: "unknown", At: j.At})
	if e := stateCapacity(terminal); e != nil {
		return e
	}
	if e := g.writer.Save(next); e != nil {
		g.fence(next)
		return fail("rclone_unknown")
	}
	g.state = next
	a.phase = "running"
	return nil
}
func (c *RcloneController) Complete(ctx context.Context, r rclonemanager.Receipt) error {
	g := c.gateway
	g.mu.Lock()
	found := -1
	for i, j := range g.state.Jobs {
		if j.Operation == rcloneCopyOperation && j.Rclone != nil && j.Rclone.ComponentJobID == r.JobID && j.Rclone.ComponentDigest == r.Plan.Digest {
			found = i
			break
		}
	}
	if found < 0 || g.state.WriteBlocked {
		g.mu.Unlock()
		return fail("rclone_unknown")
	}
	j := cloneJob(g.state.Jobs[found])
	if j.Status != "running" {
		g.mu.Unlock()
		return fail("rclone_unknown")
	}
	j.Status = r.Status
	if j.Status != "succeeded" {
		j.Status = "unknown"
		j.Code = "rclone_outcome_unknown"
	}
	j.Rclone.ResultVerified = r.ResultVerified
	next := clone(g.state)
	next.Jobs[found] = j
	next.Audit = append(next.Audit, Audit{JobID: j.ID, Actor: j.Actor, Action: rcloneCopyOperation, Digest: j.Digest, Status: j.Status, At: g.now().UTC()})
	if e := g.writer.Save(next); e != nil {
		g.fence(next)
		g.mu.Unlock()
		return fail("rclone_unknown")
	}
	g.state = next
	var access filebrowser.Access
	if a := c.entries[j.PlanID]; a != nil {
		a.phase = "done"
		access = a.access
		delete(c.entries, j.PlanID)
	}
	g.mu.Unlock()
	if access != nil {
		access.Close()
	}
	return nil
}
func (g *Gateway) RcloneReceipt(p Principal, id string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	j, e := g.rcloneJobLocked(p, id)
	if e != nil {
		return Job{}, e
	}
	return g.publicRcloneJob(j), nil
}
func (g *Gateway) RcloneProgress(p Principal, id string) (rclonemanager.Progress, error) {
	g.mu.Lock()
	j, e := g.rcloneJobLocked(p, id)
	c := g.rclone
	g.mu.Unlock()
	if e != nil {
		return rclonemanager.Progress{}, e
	}
	if c == nil {
		return rclonemanager.Progress{JobID: id, Status: j.Status}, nil
	}
	v, e := c.manager.Progress(j.Rclone.ComponentJobID)
	if e != nil && j.Status == "unknown" {
		return rclonemanager.Progress{JobID: id, Status: j.Status}, nil
	}
	v.JobID = id
	return v, e
}
func (g *Gateway) CancelRclone(p Principal, id string) error {
	g.mu.Lock()
	j, e := g.rcloneJobLocked(p, id)
	c := g.rclone
	g.mu.Unlock()
	if e != nil {
		return e
	}
	if c == nil || j.Status != "running" {
		return fail("rclone_not_running")
	}
	return c.manager.Cancel(j.Rclone.ComponentJobID)
}
func (g *Gateway) ReconcileRclone(ctx context.Context, p Principal, id string) (rclonemanager.Reconciliation, error) {
	g.mu.Lock()
	j, e := g.rcloneJobLocked(p, id)
	c := g.rclone
	if e != nil || c == nil || j.Status == "running" {
		g.mu.Unlock()
		return rclonemanager.Reconciliation{}, fail("rclone_unavailable")
	}
	version, iv := g.state.Version, g.state.Identity.Version()
	g.mu.Unlock()
	access, e := g.AcquireFileAccess(p)
	if e != nil {
		return rclonemanager.Reconciliation{}, e
	}
	defer access.Close()
	entry := &rcloneApproval{principal: p, access: access, binding: NewID(), phase: "observe", review: RcloneReview{ID: NewID(), Version: version, IdentityVersion: iv, Expires: g.now().UTC().Add(time.Minute), Component: rclonemanager.Plan{Digest: j.Rclone.ComponentDigest}}}
	g.mu.Lock()
	if len(c.entries) >= 4 {
		g.mu.Unlock()
		return rclonemanager.Reconciliation{}, fail("rclone_busy")
	}
	c.entries[entry.review.ID] = entry
	g.mu.Unlock()
	defer func() { g.mu.Lock(); delete(c.entries, entry.review.ID); g.mu.Unlock() }()
	readCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopAccess := context.AfterFunc(access.Context(), cancel)
	defer stopAccess()
	v, e := c.manager.Reconcile(readCtx, j.Rclone.ComponentJobID, entry.binding)
	v.JobID = id
	v.OriginalStatus = j.Status
	return v, e
}
func (c *RcloneController) Close() {
	c.cancel()
	c.manager.Close()
	g := c.gateway
	g.mu.Lock()
	var accesses []filebrowser.Access
	for _, a := range c.entries {
		accesses = append(accesses, a.access)
	}
	clear(c.entries)
	unpublished := g.state.Rclone == nil
	g.mu.Unlock()
	for _, a := range accesses {
		a.Close()
	}
	if unpublished {
		os.RemoveAll(filepath.Join(filepath.Dir(g.path), c.guard.Directory))
	}
}

// recoverCompanion never promotes a core unknown receipt. A pending/missing
// private receipt also invalidates an otherwise successful core terminal claim:
// the dual-log crash window is unresolved, not proof of the original outcome.
func (c *RcloneController) recoverCompanion(ctx context.Context) error {
	g := c.gateway
	g.mu.Lock()
	var jobs []Job
	for _, j := range g.state.Jobs {
		if j.Operation == rcloneCopyOperation {
			jobs = append(jobs, cloneJob(j))
		}
	}
	g.mu.Unlock()
	uncertain := map[string]bool{}
	for _, j := range jobs {
		r, e := c.manager.Wait(ctx, j.Rclone.ComponentJobID)
		if e == nil && (r.Plan.ID != j.Rclone.ComponentPlanID || r.Plan.Digest != j.Rclone.ComponentDigest) {
			return fail("rclone_storage_unavailable")
		}
		if e != nil || r.Status != "succeeded" || !r.ResultVerified {
			uncertain[j.ID] = true
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return fail("closed")
	}
	next := clone(g.state)
	changed := false
	for i, j := range next.Jobs {
		if uncertain[j.ID] && j.Status != "unknown" {
			next.Jobs[i].Status = "unknown"
			next.Jobs[i].Code = "interrupted"
			next.Audit = append(next.Audit, Audit{JobID: j.ID, Actor: j.Actor, Action: "recovery", Digest: j.Digest, Status: "unknown", At: g.now().UTC()})
			changed = true
		}
	}
	if changed {
		if len(next.Audit) > 20000 {
			return fail("capacity")
		}
		if e := g.writer.Save(next); e != nil {
			g.fence(next)
			return fail("rclone_unknown")
		}
		g.state = next
	}
	return nil
}

// A cancelled review cannot authorize package execution. Staging retention is
// bounded by the package resource cap; no user file is trashed by this method.
func (g *Gateway) CancelRcloneReview(p Principal, id string) error {
	g.mu.Lock()
	if e := g.rcloneOwnerLocked(p); e != nil {
		g.mu.Unlock()
		return e
	}
	c := g.rclone
	if c == nil {
		g.mu.Unlock()
		return fail("rclone_unavailable")
	}
	a := c.entries[id]
	if a == nil || a.phase != "preview" || !sameAccountPrincipal(a.principal, p) {
		g.mu.Unlock()
		return fail("approval_binding")
	}
	delete(c.entries, id)
	g.mu.Unlock()
	a.access.Close()
	return nil
}
