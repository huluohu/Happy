package core

import (
	"context"
	"happy.local/happy/internal/ftpservice"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/webdavservice"
	"net/netip"
	"sync"
	"time"
)

type ftpPlan struct {
	review      FTPReview
	identity    Plan
	credentials *businessAuthStage
	tls         ftpTLSStage
}
type ftpRun struct {
	runID     string
	subjects  map[string]*ftpSubjectLease
	ready     bool
	principal Principal
	record    FTPRecord
	binding   frontendTLSMaterialBinding
	ctx       context.Context
	cancel    context.CancelFunc
	users     map[string]identity.Verifier
	fallback  identity.Verifier
	rates     map[string]businessAuthRate
	service   *ftpservice.Service
	done      chan struct{}
}
type ftpController struct {
	ctx              context.Context
	cancel           context.CancelFunc
	workers          sync.WaitGroup
	plans            map[string]*ftpPlan
	active           map[string]*ftpRun
	runtime          map[string]string
	resources        map[string]*webdavservice.PrivateResources
	credentialStages map[string]string
	materialStages   map[string]ftpTLSStage
}

func (g *Gateway) initFTP() error {
	ctx, cancel := context.WithCancel(context.Background())
	g.ftp = &ftpController{ctx: ctx, cancel: cancel, plans: map[string]*ftpPlan{}, active: map[string]*ftpRun{}, runtime: map[string]string{}, resources: map[string]*webdavservice.PrivateResources{}, credentialStages: map[string]string{}, materialStages: map[string]ftpTLSStage{}}
	if g.state.FTP != nil {
		for _, r := range g.state.FTP.Services {
			if r.Phase != "ready" {
				continue
			}
			parent, e := g.webdavParent()
			if e != nil {
				return e
			}
			resource, e := webdavservice.OpenPrivateWithCustody(parent, r.ResourceID, webdavNativeCustody)
			parent.Close()
			if e != nil {
				return e
			}
			if resource.Limits() != r.Limits {
				resource.Close()
				return fail("ftp_resource_unavailable")
			}
			g.ftp.resources[r.ResourceID] = resource
		}
	}
	g.ftp.workers.Add(1)
	go func() {
		defer g.ftp.workers.Done()
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				g.mu.Lock()
				g.pruneBusinessAuthStagesLocked()
				for id := range g.ftp.credentialStages {
					if g.businessAuthStages[id] == nil {
						delete(g.ftp.credentialStages, id)
					}
				}
				for id, p := range g.ftp.plans {
					if !g.now().Before(p.review.Expires) {
						delete(g.ftp.plans, id)
					}
				}
				for id, t := range g.ftp.materialStages {
					if !g.now().Before(t.stage.public.Expires) {
						delete(g.ftp.materialStages, id)
					}
				}
				g.refreshFTPAuthLocked()
				g.mu.Unlock()
			}
		}
	}()
	return nil
}
func (g *Gateway) cancelFTPLocked() {
	if g.ftp == nil {
		return
	}
	g.ftp.cancel()
	clear(g.ftp.plans)
	clear(g.ftp.credentialStages)
	clear(g.ftp.materialStages)
	for _, r := range g.ftp.active {
		r.cancel()
		if r.service != nil {
			r.service.Revoke()
		}
	}
}
func (g *Gateway) closeFTPResources() {
	if g.ftp == nil {
		return
	}
	g.ftp.workers.Wait()
	for _, r := range g.ftp.resources {
		r.Close()
	}
}
func (g *Gateway) ftpOwnerLocked(p Principal, write bool) error {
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
func (g *Gateway) ftpVersionLocked() uint64 {
	if g.state.FTP == nil {
		return 0
	}
	return g.state.FTP.Version
}
func (g *Gateway) ftpRecordLocked(name string) (FTPRecord, bool) {
	if g.state.FTP != nil {
		for _, r := range g.state.FTP.Services {
			if r.Name == name {
				return r, true
			}
		}
	}
	return FTPRecord{}, false
}
func (g *Gateway) ftpPortPolicyLocked(c ftpservice.Config) error {
	endpoint, e := netip.ParseAddrPort(c.ControlListen)
	if e != nil || endpoint.Port() < 1024 || int(endpoint.Port()) == g.managementPort || g.managementPort >= c.PassiveFirst && g.managementPort <= c.PassiveLast {
		return fail("ftp_invalid")
	}
	return nil
}
func (g *Gateway) PreviewFTP(p Principal, d FTPDraft) (FTPReview, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.ftpOwnerLocked(p, true); e != nil {
		return FTPReview{}, e
	}
	if !namePattern.MatchString(d.Name) || d.Version != g.ftpVersionLocked() || d.Config.ServiceID != "" || g.ftp.active[d.Name] != nil || len(g.ftp.plans) >= 4 || len(g.ftp.active) >= 4 {
		return FTPReview{}, fail("ftp_conflict")
	}
	credentials, e := g.businessAuthStageLocked(p, d.AuthStageID, "ftpc-"+ftpHash(d.Name)[:24])
	if e != nil || g.ftp.credentialStages[d.AuthStageID] != d.Name {
		return FTPReview{}, fail("ftp_credentials_required")
	}
	material, ok := g.ftp.materialStages[d.MaterialID]
	if !ok || material.service != d.Name || !sameAccountPrincipal(material.stage.principal, p) || !g.now().Before(material.stage.public.Expires) || material.stage.version != g.state.Version || material.stage.identityVersion != g.state.Identity.Version() || material.stage.binding.Certificate != d.Certificate {
		return FTPReview{}, fail("ftp_tls_required")
	}
	record, exists := g.ftpRecordLocked(d.Name)
	if exists && (record.Phase != "ready" || record.OwnerID != p.Actor || record.IdentityEpoch != p.IdentityEpoch) {
		return FTPReview{}, fail("ftp_initialization_unknown")
	}
	if !exists {
		if g.state.FTP != nil && len(g.state.FTP.Services) >= 16 {
			return FTPReview{}, fail("capacity")
		}
		record = FTPRecord{Name: d.Name, Phase: "initializing", OwnerID: p.Actor, IdentityEpoch: p.IdentityEpoch, ResourceID: "ftp-" + NewID()[:32], Limits: ftpLimits(), Subjects: []FTPSubject{}}
		for _, u := range credentials.users {
			record.Subjects = append(record.Subjects, FTPSubject{Username: u.username, SubjectID: "ftpsub-" + NewID()[:32]})
		}
	}
	if len(credentials.users) != len(record.Subjects) {
		return FTPReview{}, fail("ftp_subject_binding")
	}
	for _, u := range credentials.users {
		found := false
		for _, s := range record.Subjects {
			found = found || s.Username == u.username
		}
		if !found {
			return FTPReview{}, fail("ftp_subject_binding")
		}
	}
	d.Config.ServiceID = record.ResourceID
	c, e := ftpservice.ResolveLaunchConfig(d.Config)
	if e != nil {
		return FTPReview{}, e
	}
	if e = g.ftpPortPolicyLocked(c); e != nil {
		return FTPReview{}, e
	}
	record.Config = c
	record.Certificate = d.Certificate
	record.CertificateSHA256 = material.stage.certificateSHA256
	record.MaterialID = d.MaterialID
	record.MaterialRevision = material.stage.binding.Revision
	record.LeafSHA256 = material.stage.public.Fingerprint
	record.Digest = ftpRecordDigest(record)
	review := FTPReview{ID: NewID(), Name: d.Name, Operation: ftpStartOperation, Version: d.Version, ConfigVersion: g.state.Version, IdentityVersion: g.state.Identity.Version(), Expires: g.now().UTC().Add(2 * time.Minute), Record: record}
	if credentials.public.Expires.Before(review.Expires) {
		review.Expires = credentials.public.Expires
	}
	if material.stage.public.Expires.Before(review.Expires) {
		review.Expires = material.stage.public.Expires
	}
	review.Digest = ftpHash(review)
	g.ftp.plans[review.ID] = &ftpPlan{review: review, identity: Plan{Actor: p.Actor, Session: p.Session, authority: p.authority, IdentityEpoch: p.IdentityEpoch, AuthVersion: p.AuthVersion, IdentityVersion: g.state.Identity.Version()}, credentials: credentials, tls: material}
	return copyFTPReview(review), nil
}
func (g *Gateway) PreviewFTPStop(p Principal, name string, version uint64) (FTPReview, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.ftpOwnerLocked(p, true); e != nil {
		return FTPReview{}, e
	}
	r, ok := g.ftpRecordLocked(name)
	if !ok || r.OwnerID != p.Actor || r.IdentityEpoch != p.IdentityEpoch || version != g.ftpVersionLocked() || len(g.ftp.plans) >= 4 {
		return FTPReview{}, fail("ftp_conflict")
	}
	review := FTPReview{ID: NewID(), Name: name, Operation: ftpStopOperation, Version: version, ConfigVersion: g.state.Version, IdentityVersion: g.state.Identity.Version(), Expires: g.now().UTC().Add(2 * time.Minute), Record: r}
	review.Digest = ftpHash(review)
	g.ftp.plans[review.ID] = &ftpPlan{review: review, identity: Plan{Actor: p.Actor, Session: p.Session, authority: p.authority, IdentityEpoch: p.IdentityEpoch, AuthVersion: p.AuthVersion, IdentityVersion: g.state.Identity.Version()}}
	return copyFTPReview(review), nil
}
func (g *Gateway) CancelFTP(p Principal, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.ftpOwnerLocked(p, true); e != nil {
		return e
	}
	if plan := g.ftp.plans[id]; plan != nil {
		if !g.planIdentityMatchesLocked(p, plan.identity) {
			return fail("approval_binding")
		}
		delete(g.ftp.plans, id)
		return nil
	}
	return fail("plan_missing")
}
func (g *Gateway) FTPStatus(p Principal) (FTPStatus, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.ftpOwnerLocked(p, false); e != nil {
		return FTPStatus{}, e
	}
	out := FTPStatus{Version: g.ftpVersionLocked(), Services: []FTPServiceState{}, CredentialMode: "transient-business-verifiers", TLSMode: "short-term-sealed-memory"}
	if g.state.FTP != nil {
		for _, r := range g.state.FTP.Services {
			runtime := g.ftp.runtime[r.Name]
			if runtime == "" {
				runtime = "stopped"
				if r.Phase != "ready" {
					runtime = "initialization_unknown"
				} else if r.Enabled {
					runtime = "restart_locked"
				}
			}
			row := FTPServiceState{FTPRecord: copyFTPRecord(r), Runtime: runtime}
			if run := g.ftp.active[r.Name]; run != nil && run.service != nil && runtime == "listening" {
				row.Address = run.service.Address()
				row.Occupancy = run.service.Occupancy()
			}
			out.Services = append(out.Services, row)
		}
	}
	return out, nil
}
func setFTPRecord(s *diskState, r FTPRecord) {
	if s.FTP == nil {
		s.FTP = &ftpDisk{Services: []FTPRecord{}}
	}
	for i, old := range s.FTP.Services {
		if old.Name == r.Name {
			s.FTP.Services[i] = r
			return
		}
	}
	s.FTP.Services = append(s.FTP.Services, r)
}
func (g *Gateway) ExecuteFTP(p Principal, id, digest, key string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.ftpOwnerLocked(p, true); e != nil {
		return Job{}, e
	}
	if len(key) < 3 || len(key) > 128 {
		return Job{}, fail("invalid_key")
	}
	index := p.Actor + ":" + key
	if jid, ok := g.state.Keys[index]; ok {
		for _, j := range g.state.Jobs {
			if j.ID == jid {
				if j.PlanID != id || j.Digest != digest || !ftpOperation(j.Operation) {
					return Job{}, fail("idempotency_conflict")
				}
				j.Key = ""
				return cloneJob(j), nil
			}
		}
	}
	plan := g.ftp.plans[id]
	if plan == nil {
		return Job{}, fail("plan_missing")
	}
	review := plan.review
	if digest != review.Digest || !g.planIdentityMatchesLocked(p, plan.identity) || review.Version != g.ftpVersionLocked() || review.ConfigVersion != g.state.Version || review.IdentityVersion != g.state.Identity.Version() {
		return Job{}, fail("approval_binding")
	}
	if !g.now().Before(review.Expires) {
		return Job{}, fail("approval_expired")
	}
	if review.Operation == ftpStartOperation {
		if g.ftp.active[review.Name] != nil || g.businessAuthStages[plan.credentials.public.ID] != plan.credentials || !g.now().Before(plan.credentials.public.Expires) || g.ftp.materialStages[review.Record.MaterialID].service != review.Name {
			return Job{}, fail("ftp_conflict")
		}
	}
	next := clone(g.state)
	if next.FTP == nil {
		next.FTP = &ftpDisk{Services: []FTPRecord{}}
	}
	next.FTP.Version++
	record := copyFTPRecord(review.Record)
	record.Enabled = review.Operation == ftpStartOperation
	record.Revision = next.FTP.Version
	setFTPRecord(&next, record)
	job := Job{Operation: review.Operation, Service: review.Name, PlanID: id, ID: NewID(), Actor: p.Actor, Key: key, Digest: digest, Status: "running", Version: g.state.Version, At: g.now().UTC()}
	next.Jobs = append(next.Jobs, job)
	next.Keys[index] = job.ID
	raiseStateFeatureSchema(&next)
	if e := stateCapacity(next); e != nil {
		return Job{}, e
	}
	if e := g.writer.Save(next); e != nil {
		g.fence(next)
		job.Status = "unknown"
		job.Code = "persistence_uncertain"
		job.Key = ""
		return cloneJob(job), fail("outcome_unknown")
	}
	g.state = next
	delete(g.ftp.plans, id)
	if review.Operation == ftpStopOperation {
		g.ftp.runtime[review.Name] = "stopping"
		run := g.ftp.active[review.Name]
		if run != nil {
			run.cancel()
			if run.service != nil {
				run.service.Revoke()
			}
		}
		g.ftp.workers.Add(1)
		go func() {
			defer g.ftp.workers.Done()
			if run != nil {
				<-run.done
			}
			g.mu.Lock()
			g.ftp.runtime[review.Name] = "stopped"
			g.finishFTPJobLocked(job, "succeeded", "")
			g.mu.Unlock()
		}()
		job.Key = ""
		return job, nil
	}
	ctx, cancel := context.WithCancel(g.ftp.ctx)
	run := &ftpRun{principal: p, record: record, binding: plan.tls.stage.binding, ctx: ctx, cancel: cancel, users: map[string]identity.Verifier{}, rates: map[string]businessAuthRate{}, done: make(chan struct{})}
	run.initSubjects(job.ID)
	for _, u := range plan.credentials.users {
		run.users[u.username] = u.verifier
		run.fallback = u.verifier
	}
	delete(g.businessAuthStages, plan.credentials.public.ID)
	delete(g.ftp.credentialStages, plan.credentials.public.ID)
	delete(g.ftp.materialStages, record.MaterialID)
	g.ftp.active[record.Name] = run
	g.ftp.runtime[record.Name] = "starting"
	g.ftp.workers.Add(1)
	go g.runFTP(job, run)
	job.Key = ""
	return job, nil
}
func (g *Gateway) finishFTPJobLocked(job Job, status, code string) bool {
	if g.state.WriteBlocked {
		return false
	}
	next := clone(g.state)
	found := false
	for i, j := range next.Jobs {
		if j.ID == job.ID {
			if j.Status != "running" {
				return false
			}
			next.Jobs[i].Status = status
			next.Jobs[i].Code = code
			found = true
		}
	}
	if !found {
		return false
	}
	next.Audit = append(next.Audit, Audit{JobID: job.ID, Actor: job.Actor, Action: job.Operation, Digest: job.Digest, Status: status, Service: job.Service, At: g.now().UTC()})
	if stateCapacity(next) != nil || g.writer.Save(next) != nil {
		g.fence(next)
		return false
	}
	g.state = next
	return true
}
func (g *Gateway) runFTP(job Job, r *ftpRun) {
	defer g.ftp.workers.Done()
	defer close(r.done)
	defer r.cancel()
	defer func() {
		g.mu.Lock()
		if g.ftp.active[r.record.Name] == r {
			delete(g.ftp.active, r.record.Name)
		}
		if g.frontendTLSProvider != nil {
			_ = g.frontendTLSProvider.lock(r.record.MaterialID)
		}
		clear(r.users)
		g.mu.Unlock()
	}()
	g.mu.Lock()
	resource := g.ftp.resources[r.record.ResourceID]
	g.mu.Unlock()
	if r.record.Phase == "initializing" {
		parent, e := g.webdavParent()
		if e == nil {
			resource, e = webdavservice.CreatePrivateWithCustody(parent, r.record.ResourceID, r.record.Limits, webdavNativeCustody)
			parent.Close()
		}
		if e != nil {
			g.mu.Lock()
			g.ftp.runtime[r.record.Name] = "initialization_unknown"
			g.finishFTPJobLocked(job, "unknown", "initialization_unconfirmed")
			g.mu.Unlock()
			return
		}
		g.mu.Lock()
		g.ftp.resources[r.record.ResourceID] = resource
		if g.closed || g.state.WriteBlocked || r.ctx.Err() != nil {
			g.finishFTPJobLocked(job, "unknown", "initialization_unconfirmed")
			g.mu.Unlock()
			return
		}
		next := clone(g.state)
		r.record.Phase = "ready"
		setFTPRecord(&next, r.record)
		if e = g.writer.Save(next); e != nil {
			g.fence(next)
			g.mu.Unlock()
			return
		}
		g.state = next
		g.mu.Unlock()
	}
	g.mu.Lock()
	config, e := g.ftpTLSLocked(r.record)
	live := g.ftpGrantLiveLocked(r)
	g.mu.Unlock()
	if e != nil || !live || resource == nil {
		g.mu.Lock()
		g.ftp.runtime[r.record.Name] = "failed"
		g.finishFTPJobLocked(job, "failed", "ftp_listener_unavailable")
		g.mu.Unlock()
		return
	}
	service, e := ftpservice.Start(r.ctx, r.record.Config, config, ftpBusinessAuthority{g, r}, resource)
	g.mu.Lock()
	if e != nil || !g.ftpGrantLiveLocked(r) {
		g.ftp.runtime[r.record.Name] = "failed"
		g.finishFTPJobLocked(job, "failed", "ftp_listener_unavailable")
		g.mu.Unlock()
		if service != nil {
			service.Close(context.Background())
		}
		return
	}
	r.service = service
	r.ready = true
	g.ftp.runtime[r.record.Name] = "listening"
	if !g.finishFTPJobLocked(job, "succeeded", "") {
		r.cancel()
	}
	g.mu.Unlock()
	select {
	case <-r.ctx.Done():
	case <-service.Done():
	}
	r.cancel()
	service.Close(context.Background())
	g.mu.Lock()
	if g.ftp.runtime[r.record.Name] == "listening" {
		g.ftp.runtime[r.record.Name] = "revoked"
	}
	g.mu.Unlock()
}
func (g *Gateway) FTPReadReceipt(p Principal, id, digest string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.ftpOwnerLocked(p, false); e != nil {
		return Job{}, e
	}
	if !validWOLHex(id, 48) || !validWOLHex(digest, 64) {
		return Job{}, fail("ftp_invalid")
	}
	var found *Job
	for _, j := range g.state.Jobs {
		if j.Actor == p.Actor && j.PlanID == id && j.Digest == digest && ftpOperation(j.Operation) {
			if found != nil {
				return Job{}, fail("idempotency_conflict")
			}
			v := cloneJob(j)
			v.Key = ""
			found = &v
		}
	}
	if found == nil {
		return Job{}, fail("plan_missing")
	}
	return *found, nil
}
