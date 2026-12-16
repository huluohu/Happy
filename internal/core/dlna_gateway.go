package core

import (
	"context"
	"errors"
	"happy.local/happy/internal/dlnaservice"
	"happy.local/happy/internal/filebrowser"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type dlnaPlan struct {
	review   DLNAReview
	record   DLNARecord
	identity Plan
	provider *dlnaservice.DiskSnapshot
	mount    dlnaSpoolIdentity
}
type dlnaRun struct {
	principal Principal
	ctx       context.Context
	cancel    context.CancelFunc
	provider  *dlnaservice.DiskSnapshot
	access    filebrowser.Access
	service   *dlnaservice.Service
	planID    string
	deviceID  string // canonical advertised UDN, held through listener cleanup
	ready     bool
	reason    string
	done      chan struct{}
}
type dlnaController struct {
	ctx        context.Context
	cancel     context.CancelFunc
	workers    sync.WaitGroup
	plans      map[string]*dlnaPlan
	active     map[string]*dlnaRun
	runtime    map[string]string
	preparing  int
	importSlot chan struct{}
}

func (g *Gateway) initDLNA() {
	ctx, cancel := context.WithCancel(context.Background())
	g.dlna = &dlnaController{ctx: ctx, cancel: cancel, plans: map[string]*dlnaPlan{}, active: map[string]*dlnaRun{}, runtime: map[string]string{}, importSlot: make(chan struct{}, 1)}
	g.dlna.workers.Add(1)
	go g.dlnaJanitor()
}
func (g *Gateway) dlnaJanitor() {
	defer g.dlna.workers.Done()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-g.dlna.ctx.Done():
			g.mu.Lock()
			plans := g.dlna.plans
			g.dlna.plans = map[string]*dlnaPlan{}
			g.mu.Unlock()
			for _, p := range plans {
				if p.provider != nil {
					p.provider.Close()
				}
			}
			return
		case <-ticker.C:
			g.mu.Lock()
			expired := []*dlnaservice.DiskSnapshot{}
			for id, p := range g.dlna.plans {
				if !g.now().Before(p.review.Expires) {
					delete(g.dlna.plans, id)
					if p.provider != nil {
						expired = append(expired, p.provider)
					}
				}
			}
			g.mu.Unlock()
			for _, provider := range expired {
				provider.Close()
			}
		}
	}
}
func (g *Gateway) cancelDLNALocked() {
	if g.dlna == nil {
		return
	}
	g.dlna.cancel()
	for _, run := range g.dlna.active {
		run.reason = "closed"
		run.cancel()
	}
}
func (g *Gateway) dlnaOwnerLocked(p Principal, write bool) error {
	if e := g.authorizeLocked(p, write); e != nil {
		return e
	}
	if g.state.Identity == nil || !auditFullAccess(p) {
		return fail("forbidden")
	}
	if write && g.state.WriteBlocked {
		return fail("recovery_required")
	}
	return nil
}
func (g *Gateway) dlnaVersionLocked() uint64 {
	if g.state.DLNA == nil {
		return 0
	}
	return g.state.DLNA.Version
}
func (g *Gateway) dlnaRecordLocked(name string) (DLNARecord, bool) {
	if g.state.DLNA != nil {
		for _, r := range g.state.DLNA.Services {
			if r.Name == name {
				return r, true
			}
		}
	}
	return DLNARecord{}, false
}
func (g *Gateway) dlnaManagementLocked(c dlnaservice.Config) error {
	endpoint, e := netip.ParseAddrPort(c.HTTPListen)
	if e != nil || endpoint.Port() < 1024 || int(endpoint.Port()) == g.managementPort {
		return fail("dlna_listener_invalid")
	}
	for _, target := range c.EventTargets {
		if int(target.Port()) == g.managementPort {
			return fail("network_management_port_reserved")
		}
	}
	if c.SSDP != nil {
		addr, e := netip.ParseAddrPort(c.SSDP.Listen)
		if e != nil || int(addr.Port()) == g.managementPort {
			return fail("network_management_port_reserved")
		}
		for _, target := range c.SSDP.NotifyTargets {
			if int(target.Port()) == g.managementPort {
				return fail("network_management_port_reserved")
			}
		}
	}
	if c.Network != nil && !endpoint.Addr().IsLoopback() {
		if g.privateNetworkBlocked {
			return fail("network_management_policy_required")
		}
		if g.managementNetwork.IsValid() {
			if g.managementNetwork.Contains(endpoint.Addr()) {
				return fail("network_management_network_reserved")
			}
			for _, p := range c.AllowedClients {
				if p.Overlaps(g.managementNetwork) {
					return fail("network_management_network_reserved")
				}
			}
		}
	}
	return nil
}

// A public UPnP identity is case-insensitive. A second instance with the
// same UUID would appear to control points as the same device, and the first
// instance's byebye would withdraw the second too. Only live runs (including
// starts and teardown) reserve it; an unconfirmed preview never does.
func (g *Gateway) dlnaDeviceAvailableLocked(deviceID string) error {
	deviceID = strings.ToLower(deviceID)
	for _, run := range g.dlna.active {
		if run.deviceID == deviceID {
			return fail("dlna_device_in_use")
		}
	}
	return nil
}

func (g *Gateway) PreviewDLNA(ctx context.Context, p Principal, draft DLNADraft) (DLNAReview, error) {
	if ctx == nil {
		return DLNAReview{}, fail("dlna_cancelled")
	}
	g.mu.Lock()
	if e := g.dlnaOwnerLocked(p, true); e != nil {
		g.mu.Unlock()
		return DLNAReview{}, e
	}
	if !namePattern.MatchString(draft.Name) || draft.Version != g.dlnaVersionLocked() || !validDLNASelections(draft.Selections) || !validDLNAFolderScope(draft.FolderScope, draft.Selections) {
		g.mu.Unlock()
		return DLNAReview{}, fail("dlna_invalid")
	}
	if g.dlna.preparing+len(g.dlna.plans) >= 4 || len(g.dlna.active) >= 4 {
		g.mu.Unlock()
		return DLNAReview{}, fail("dlna_busy")
	}
	if _, exists := g.dlna.active[draft.Name]; exists {
		g.mu.Unlock()
		return DLNAReview{}, fail("dlna_requires_stop")
	}
	if e := g.dlnaDeviceAvailableLocked(draft.Config.DeviceID); e != nil {
		g.mu.Unlock()
		return DLNAReview{}, e
	}
	if _, exists := g.dlnaRecordLocked(draft.Name); !exists && g.state.DLNA != nil && len(g.state.DLNA.Services) >= 16 {
		g.mu.Unlock()
		return DLNAReview{}, fail("capacity")
	}
	bound := Plan{Actor: p.Actor, Session: p.Session, authority: p.authority, IdentityEpoch: p.IdentityEpoch, AuthVersion: p.AuthVersion, IdentityVersion: g.state.Identity.Version()}
	version := g.state.Version
	id := NewID()
	draft.FolderScope = copyDLNAFolderScope(draft.FolderScope)
	draft.Selections = append([]DLNASelection(nil), draft.Selections...)
	g.dlna.preparing++
	g.dlna.workers.Add(1)
	g.mu.Unlock()
	defer func() { g.mu.Lock(); g.dlna.preparing--; g.mu.Unlock(); g.dlna.workers.Done() }()
	prepare, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	stop := context.AfterFunc(g.dlna.ctx, cancel)
	defer stop()
	config := draft.Config
	config.ApprovedShareID = "dlna-" + id
	config.ApprovedDigest = ""
	config.ApprovedNetworkDigest = ""
	prepared, e := g.prepareDLNAOwned(prepare, p, draft.Selections, draft.FolderScope, config.ApprovedShareID)
	if e != nil {
		return DLNAReview{}, e
	}
	provider := prepared.snapshot
	keep := false
	defer func() {
		if !keep {
			provider.Close()
		}
	}()
	snapshot, e := provider.Snapshot(prepare)
	if e != nil {
		return DLNAReview{}, e
	}
	if draft.FolderScope != nil {
		snapshot.Resources, e = dlnaOrderExactMemberResources(draft.Selections, snapshot.Resources)
		if e != nil {
			return DLNAReview{}, e
		}
	}
	config.ApprovedDigest, e = dlnaservice.Digest(snapshot)
	if e != nil {
		return DLNAReview{}, e
	}
	config, e = dlnaservice.ResolveConfig(config)
	if e != nil {
		return DLNAReview{}, e
	}
	if config.Network != nil {
		config.ApprovedNetworkDigest, e = dlnaservice.NetworkDigest(config)
		if e != nil {
			return DLNAReview{}, e
		}
		if e = dlnaservice.ValidateNetwork(config); e != nil {
			return DLNAReview{}, e
		}
	}
	record := DLNARecord{Name: draft.Name, Selections: append([]DLNASelection(nil), draft.Selections...), Resources: snapshot.Resources, Config: config, FolderScope: draft.FolderScope}
	record.Digest = dlnaRecordDigest(record)
	if prepare.Err() != nil {
		return DLNAReview{}, prepare.Err()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e = g.dlnaOwnerLocked(p, true); e != nil {
		return DLNAReview{}, e
	}
	if !g.planIdentityMatchesLocked(p, bound) || g.state.Version != version || g.dlnaVersionLocked() != draft.Version {
		return DLNAReview{}, fail("config_conflict")
	}
	if e = g.dlnaDeviceAvailableLocked(config.DeviceID); e != nil {
		return DLNAReview{}, e
	}
	if e = g.dlnaManagementLocked(config); e != nil {
		return DLNAReview{}, e
	}
	review := DLNAReview{ID: id, Name: draft.Name, Operation: dlnaStartOperation, Version: draft.Version, ConfigVersion: version, Expires: g.now().UTC().Add(2 * time.Minute), Selections: record.Selections, Resources: record.Resources, Config: config, FolderScope: record.FolderScope}
	review.Digest = dlnaReviewDigest(review, record.Digest)
	g.dlna.plans[id] = &dlnaPlan{review: review, record: record, identity: bound, provider: provider, mount: prepared.mount}
	keep = true
	return copyDLNAReview(review), nil
}
func (g *Gateway) PreviewDLNAStop(p Principal, name string, version uint64) (DLNAReview, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.dlnaOwnerLocked(p, true); e != nil {
		return DLNAReview{}, e
	}
	record, ok := g.dlnaRecordLocked(name)
	if !ok || version != g.dlnaVersionLocked() {
		return DLNAReview{}, fail("config_conflict")
	}
	if len(g.dlna.plans) >= 4 {
		return DLNAReview{}, fail("dlna_busy")
	}
	bound := Plan{Actor: p.Actor, Session: p.Session, authority: p.authority, IdentityEpoch: p.IdentityEpoch, AuthVersion: p.AuthVersion, IdentityVersion: g.state.Identity.Version()}
	review := DLNAReview{ID: NewID(), Name: name, Operation: dlnaStopOperation, Version: version, ConfigVersion: g.state.Version, Expires: g.now().UTC().Add(2 * time.Minute), Selections: record.Selections, Resources: record.Resources, Config: record.Config, FolderScope: record.FolderScope}
	review.Digest = dlnaReviewDigest(review, record.Digest)
	g.dlna.plans[review.ID] = &dlnaPlan{review: review, record: record, identity: bound}
	return copyDLNAReview(review), nil
}
func (g *Gateway) CancelDLNA(p Principal, id string) error {
	g.mu.Lock()
	if e := g.dlnaOwnerLocked(p, true); e != nil {
		g.mu.Unlock()
		return e
	}
	if plan, ok := g.dlna.plans[id]; ok {
		if !g.planIdentityMatchesLocked(p, plan.identity) {
			g.mu.Unlock()
			return fail("approval_binding")
		}
		delete(g.dlna.plans, id)
		g.mu.Unlock()
		if plan.provider != nil {
			plan.provider.Close()
		}
		return nil
	}
	for _, run := range g.dlna.active {
		// A successful start consumed its review. Retiring a stale review
		// must not stop a ready listener; the exact separate approved Stop
		// remains the only owner request to stop that ready share.
		if run.planID == id && !run.ready {
			run.reason = "cancelled"
			run.cancel()
			g.mu.Unlock()
			return nil
		}
	}
	g.mu.Unlock()
	return fail("plan_missing")
}
func (g *Gateway) DLNAStatus(p Principal) (DLNAStatus, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.dlnaOwnerLocked(p, false); e != nil {
		return DLNAStatus{}, e
	}
	out := DLNAStatus{Version: g.dlnaVersionLocked(), Services: []DLNAServiceState{}}
	if g.state.DLNA != nil {
		for _, record := range g.state.DLNA.Services {
			state := DLNAServiceState{Selections: append([]DLNASelection(nil), record.Selections...), Config: copyDLNARecord(record).Config, Name: record.Name, Revision: record.Revision, Enabled: record.Enabled, Digest: record.Digest, Runtime: "stopped", FolderScope: copyDLNAFolderScope(record.FolderScope)}
			if record.Enabled {
				state.Runtime = "restart_locked"
			}
			if status, ok := g.dlna.runtime[record.Name]; ok {
				state.Runtime = status
			}
			if run, ok := g.dlna.active[record.Name]; ok {
				state.Runtime = "starting"
				if run.ready {
					state.Runtime = "listening"
					state.Address = run.service.Address()
				}
				if run.ctx.Err() != nil {
					state.Runtime = "stopping"
				}
			}
			out.Services = append(out.Services, state)
		}
	}
	return out, nil
}
func (g *Gateway) ExecuteDLNA(p Principal, id, digest, key string) (Job, error) {
	// Resource version/ownership reads occur outside g.mu. Admission is rechecked
	// afterwards and the retained Access synchronously revokes the active service.
	g.mu.Lock()
	if e := g.dlnaOwnerLocked(p, true); e != nil {
		g.mu.Unlock()
		return Job{}, e
	}
	if len(key) < 3 || len(key) > 128 {
		g.mu.Unlock()
		return Job{}, fail("invalid_key")
	}
	index := p.Actor + ":" + key
	if jid, ok := g.state.Keys[index]; ok {
		for _, j := range g.state.Jobs {
			if j.ID == jid {
				g.mu.Unlock()
				if j.PlanID != id || j.Digest != digest || (j.Operation != dlnaStartOperation && j.Operation != dlnaStopOperation) {
					return Job{}, fail("idempotency_conflict")
				}
				return cloneJob(j), nil
			}
		}
	}
	plan, ok := g.dlna.plans[id]
	if !ok {
		g.mu.Unlock()
		return Job{}, fail("plan_missing")
	}
	review := plan.review
	g.mu.Unlock()
	if review.Operation != dlnaStartOperation {
		return g.acceptDLNA(p, id, digest, key, index, plan, nil, nil, false)
	}
	if plan.record.Selections[0].FolderID == "" {
		access, err := g.checkDLNASelections(p, plan.record.Selections)
		if err != nil {
			return Job{}, err
		}
		return g.acceptDLNA(p, id, digest, key, index, plan, access, nil, false)
	}

	// Only the generic owner/session access outlives this request. Keep the
	// folder control lease across roster proof and durable acceptance; other
	// enrolled folder requests must not interleave between those two steps.
	access, err := g.AcquireFileAccess(p)
	if err != nil {
		return Job{}, err
	}
	handedOff := false
	defer func() {
		if !handedOff {
			access.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(access.Context(), filebrowser.ControlTimeout)
	defer cancel()
	var job Job
	var decisionErr error
	err = g.WithEnrolledFolderMedia(ctx, p, func(media *filebrowser.FolderMedia, a filebrowser.Access) error {
		folder, ok := a.(*enrolledFolderAccess)
		if !ok {
			return fileError("files_forbidden")
		}
		items, err := dlnaReadFolderSelection(media, a, plan.record.Selections, plan.record.FolderScope)
		changed := errors.Is(err, errDLNAFolderChanged)
		if err != nil && !changed {
			return err
		}
		if plan.record.FolderScope != nil && !dlnaExactMemberResources(items, plan.record.Resources) {
			changed = true
		}
		if !changed {
			spool, err := openDLNAMountedSpool(folder)
			if err != nil {
				return err
			}
			var current dlnaSpoolIdentity
			if spool != nil {
				defer spool.close()
				current = spool.identity()
			}
			changed = current != plan.mount || (plan.record.FolderScope != nil && (spool == nil || spool.sharesAppDevice()))
		}
		if err = folder.Check(); err != nil {
			return err
		}
		handedOff = true
		job, decisionErr = g.acceptDLNA(p, id, digest, key, index, plan, access, folder, changed)
		return decisionErr
	})
	// Folder-medium cleanup does not change an already durable outcome. A
	// write with an uncertain result keeps its existing error and receipt.
	if job.ID != "" {
		return job, decisionErr
	}
	return job, err
}

// acceptDLNA owns access once called; only an accepted start transfers it to
// the worker. When folder is non-nil the caller holds enrolledFolderControl.
func (g *Gateway) acceptDLNA(p Principal, id, digest, key, index string, plan *dlnaPlan, access filebrowser.Access, folder *enrolledFolderAccess, folderChanged bool) (Job, error) {
	review := plan.review
	var e error
	keep := false
	var discard *dlnaservice.DiskSnapshot
	defer func() {
		if discard != nil {
			discard.Close()
		}
	}()
	defer func() {
		if !keep && access != nil {
			access.Close()
		}
	}()
	g.mu.Lock()
	defer g.mu.Unlock()
	if e = g.dlnaOwnerLocked(p, true); e != nil {
		return Job{}, e
	}
	if folder != nil && !folder.authorizedLocked() {
		return Job{}, fileError("files_forbidden")
	}
	if jid, exists := g.state.Keys[index]; exists {
		for _, old := range g.state.Jobs {
			if old.ID == jid {
				if old.PlanID != id || old.Digest != digest || (old.Operation != dlnaStartOperation && old.Operation != dlnaStopOperation) {
					return Job{}, fail("idempotency_conflict")
				}
				return cloneJob(old), nil
			}
		}
	}
	current, ok := g.dlna.plans[id]
	if !ok || current != plan {
		return Job{}, fail("plan_missing")
	}
	if digest != review.Digest || !g.planIdentityMatchesLocked(p, plan.identity) {
		return Job{}, fail("approval_binding")
	}
	if !g.now().Before(review.Expires) {
		return Job{}, fail("approval_expired")
	}
	if review.Version != g.dlnaVersionLocked() || review.ConfigVersion != g.state.Version {
		return Job{}, fail("config_conflict")
	}
	if len(g.state.Jobs) >= 10000 || len(g.state.Keys) >= 10000 || len(g.state.Audit) >= 20000 || g.dlnaVersionLocked() >= configurationMaxVersion {
		return Job{}, fail("capacity")
	}
	if folderChanged {
		// Only an exact, published approval may settle this as definite
		// failure. No service record, version, listener, or resource is changed.
		job := Job{Operation: review.Operation, Service: review.Name, PlanID: id, ID: NewID(),
			Actor: p.Actor, Key: key, Digest: digest, Status: "failed", Code: errDLNAFolderChanged.Error(),
			Version: g.state.Version, At: g.now().UTC()}
		next := clone(g.state)
		if next.DLNA == nil {
			next.DLNA = &dlnaDisk{Services: []DLNARecord{}}
		}
		next.Jobs = append(next.Jobs, job)
		next.Keys[index] = job.ID
		next.Audit = append(next.Audit, Audit{JobID: job.ID, Actor: p.Actor, Action: job.Operation,
			Digest: digest, Status: "failed", At: job.At, Service: job.Service})
		raiseStateFeatureSchema(&next)
		if e = stateCapacity(next); e != nil {
			return Job{}, e
		}
		if e = g.writer.Save(next); e != nil {
			g.fence(next)
			job.Status = "unknown"
			job.Code = "persistence_uncertain"
			return cloneJob(job), fail("outcome_unknown")
		}
		g.state = next
		delete(g.dlna.plans, id)
		discard = plan.provider
		return cloneJob(job), nil
	}
	if review.Operation == dlnaStartOperation {
		if _, ok = g.dlna.active[review.Name]; ok {
			return Job{}, fail("dlna_requires_stop")
		}
		if e = g.dlnaDeviceAvailableLocked(plan.record.Config.DeviceID); e != nil {
			return Job{}, e
		}
		if len(g.dlna.active) >= 4 {
			return Job{}, fail("dlna_busy")
		}
		if e = g.dlnaManagementLocked(plan.record.Config); e != nil {
			return Job{}, e
		}
	}
	next := clone(g.state)
	if next.DLNA == nil {
		next.DLNA = &dlnaDisk{Services: []DLNARecord{}}
	}
	next.DLNA.Version++
	record := copyDLNARecord(plan.record)
	record.Enabled = review.Operation == dlnaStartOperation
	record.Revision = next.DLNA.Version
	updated := false
	for i, r := range next.DLNA.Services {
		if r.Name == record.Name {
			next.DLNA.Services[i] = record
			updated = true
			break
		}
	}
	if !updated {
		next.DLNA.Services = append(next.DLNA.Services, record)
	}
	job := Job{Operation: review.Operation, Service: review.Name, PlanID: id, ID: NewID(), Actor: p.Actor, Key: key, Digest: digest, Status: "running", Version: g.state.Version, At: g.now().UTC()}
	next.Jobs = append(next.Jobs, job)
	next.Keys[index] = job.ID
	raiseStateFeatureSchema(&next)
	terminal := clone(next)
	terminal.Jobs[len(terminal.Jobs)-1].Status = "failed"
	terminal.Jobs[len(terminal.Jobs)-1].Code = "dlna_listener_unavailable"
	terminal.Audit = append(terminal.Audit, Audit{JobID: job.ID, Actor: p.Actor, Action: job.Operation, Digest: digest, Status: "failed", At: job.At, Service: review.Name})
	if e = stateCapacity(terminal); e != nil {
		return Job{}, e
	}
	if e = g.writer.Save(next); e != nil {
		g.fence(next)
		job.Status = "unknown"
		job.Code = "persistence_uncertain"
		return cloneJob(job), fail("outcome_unknown")
	}
	g.state = next
	delete(g.dlna.plans, id)
	if review.Operation == dlnaStopOperation {
		run := g.dlna.active[review.Name]
		if run != nil {
			run.reason = "stopped"
			run.cancel()
		}
		g.dlna.workers.Add(1)
		go func() {
			defer g.dlna.workers.Done()
			if run != nil {
				<-run.done
			}
			g.mu.Lock()
			g.dlna.runtime[review.Name] = "stopped"
			g.finishDLNAJobLocked(job, "succeeded", "")
			g.mu.Unlock()
		}()
		return cloneJob(job), nil
	}
	ctx, cancel := context.WithCancel(g.dlna.ctx)
	run := &dlnaRun{ctx: ctx, cancel: cancel, provider: plan.provider, access: access, principal: p, planID: id, deviceID: strings.ToLower(plan.record.Config.DeviceID), done: make(chan struct{})}
	g.dlna.active[review.Name] = run
	keep = true
	g.dlna.workers.Add(1)
	go g.runDLNA(job, plan, run)
	return cloneJob(job), nil
}
func (g *Gateway) finishDLNAJobLocked(job Job, status, code string) bool {
	if g.state.WriteBlocked {
		return false
	}
	next := clone(g.state)
	for i, j := range next.Jobs {
		if j.ID == job.ID {
			job = j
			job.Status = status
			job.Code = code
			next.Jobs[i] = job
		}
	}
	next.Audit = append(next.Audit, Audit{JobID: job.ID, Actor: job.Actor, Action: job.Operation, Digest: job.Digest, Status: status, At: g.now().UTC(), Service: job.Service})
	if len(next.Audit) > 20000 || len(next.Jobs) > 10000 {
		g.fence(next)
		return false
	}
	if e := g.writer.Save(next); e != nil {
		g.fence(next)
		return false
	}
	g.state = next
	return true
}
func (g *Gateway) runDLNA(job Job, plan *dlnaPlan, run *dlnaRun) {
	defer g.dlna.workers.Done()
	stop := context.AfterFunc(run.access.Context(), run.cancel)
	defer stop()
	defer run.cancel()
	runtime := "failed"
	service, e := dlnaservice.Start(run.ctx, plan.record.Config, run.provider)
	if e == nil {
		g.mu.Lock()
		if g.closed || run.ctx.Err() != nil || g.dlnaOwnerLocked(run.principal, true) != nil {
			e = errors.New("cancelled")
		}
		if e == nil && g.finishDLNAJobLocked(job, "succeeded", "") {
			run.service = service
			run.ready = true
		}
		g.mu.Unlock()
		if e == nil && run.ready {
			runtime = "revoked"
			select {
			case <-run.ctx.Done():
			case <-service.Done():
				runtime = "failed"
			}
		}
		_ = service.Close(context.Background())
	}
	run.provider.Close()
	run.access.Close()
	g.mu.Lock()
	if run.reason != "" {
		runtime = run.reason
	}
	if !run.ready {
		g.finishDLNAJobLocked(job, "failed", "dlna_listener_unavailable")
	}
	delete(g.dlna.active, job.Service)
	g.dlna.runtime[job.Service] = runtime
	g.mu.Unlock()
	close(run.done)
}

// DLNAReceipt reads only the original actor/key/plan/digest receipt; it never
// restarts a locked service or reconstructs an approval after process restart.
func (g *Gateway) DLNAReceipt(p Principal, id, digest, key string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.dlnaOwnerLocked(p, false); e != nil {
		return Job{}, e
	}
	if len(key) < 3 || len(key) > 128 || !validWOLHex(id, 48) || !validWOLHex(digest, 64) {
		return Job{}, fail("invalid_key")
	}
	jid, ok := g.state.Keys[p.Actor+":"+key]
	if !ok {
		return Job{}, fail("plan_missing")
	}
	for _, j := range g.state.Jobs {
		if j.ID == jid && j.PlanID == id && j.Digest == digest && (j.Operation == dlnaStartOperation || j.Operation == dlnaStopOperation) {
			return cloneJob(j), nil
		}
	}
	return Job{}, fail("idempotency_conflict")
}

// DLNAReadReceipt is a strictly read-only detached evidence lookup. A fresh
// current owner session must still be the exact original actor. It neither uses
// nor reveals execution keys, reconstructs plans, nor changes listener state.
func (g *Gateway) DLNAReadReceipt(p Principal, id, digest string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.dlnaOwnerLocked(p, false); e != nil {
		return Job{}, e
	}
	if !validWOLHex(id, 48) || !validWOLHex(digest, 64) {
		return Job{}, fail("dlna_invalid")
	}
	var found *Job
	for _, j := range g.state.Jobs {
		if j.Actor == p.Actor && j.PlanID == id && j.Digest == digest && (j.Operation == dlnaStartOperation || j.Operation == dlnaStopOperation) {
			if found != nil {
				return Job{}, fail("idempotency_conflict")
			}
			copy := cloneJob(j)
			copy.Key = ""
			found = &copy
		}
	}
	if found == nil {
		return Job{}, fail("plan_missing")
	}
	return *found, nil
}
