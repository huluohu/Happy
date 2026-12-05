package core

import (
	"context"
	"encoding/json"
	"happy.local/happy/internal/cloudflaredmanager"
	"net"
	"strconv"
	"strings"
	"time"
)

type cloudflaredApproval struct {
	review             CloudflaredReview
	principal          Principal
	credential, source string
	executing          bool
	cancel             context.CancelFunc
}
type cloudflaredController struct {
	live        *cloudflaredLiveController
	component   *CloudflaredComponent
	credentials CloudflaredCredentialResolver
	ctx         context.Context
	cancel      context.CancelFunc
	plans       map[string]*cloudflaredApproval
	preparing   int
}

// ConfigureCloudflared is trusted startup injection only. Ownership of component
// transfers on success; credential snapshot belongs to startup and must be closed
// only after Gateway.Close has drained consumers. There is no native path DTO.
func (g *Gateway) ConfigureCloudflared(ctx context.Context, component *CloudflaredComponent, credentials CloudflaredCredentialResolver) error {
	if ctx == nil || ctx.Err() != nil || component == nil || component.component == nil || credentials == nil {
		return fail("cloudflared_unavailable")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.cloudflared != nil {
		return fail("cloudflared_unavailable")
	}
	life, cancel := context.WithCancel(context.Background())
	g.cloudflared = &cloudflaredController{component: component, credentials: credentials, ctx: life, cancel: cancel, plans: map[string]*cloudflaredApproval{}}
	return nil
}
func (g *Gateway) cloudflaredOwnerLocked(p Principal) error {
	if e := g.authorizeLocked(p, true); e != nil {
		return e
	}
	if g.state.Identity == nil || !auditFullAccess(p) {
		return fail("cloudflared_forbidden")
	}
	return nil
}
func (g *Gateway) cloudflaredVersionLocked() uint64 {
	if g.state.Cloudflared == nil {
		return 0
	}
	return g.state.Cloudflared.Version
}
func (g *Gateway) cloudflaredSourceLocked(name, tunnel, hostname string) (cloudflaredmanager.Definition, string, error) {
	for _, s := range g.state.Services {
		if s.Name == name {
			host, port, e := net.SplitHostPort(s.Listen)
			n, _ := strconv.Atoi(port)
			if e != nil || host != "127.0.0.1" || n < 1024 || n == g.managementPort || serviceKind(s) != "http" || (s.FrontendProtocol != "" && s.FrontendProtocol != "http") || s.HTTPHost == "" || s.HTTPPathPrefix != "" || s.HTTPStripPrefix {
				return cloudflaredmanager.Definition{}, "", fail("cloudflared_source_invalid")
			}
			d := cloudflaredmanager.Definition{TunnelID: tunnel, Hostname: hostname, Origin: "http://" + s.Listen, OriginHost: s.HTTPHost}
			if cloudflaredmanager.ValidateDefinition(d) != nil {
				return d, "", fail("cloudflared_source_invalid")
			}
			return d, cloudflaredHash(s), nil
		}
	}
	return cloudflaredmanager.Definition{}, "", fail("cloudflared_source_invalid")
}
func (g *Gateway) cloudflaredPruneLocked() {
	g.cloudflaredLivePruneLocked()
	if g.cloudflared == nil {
		return
	}
	for id, a := range g.cloudflared.plans {
		if !g.now().Before(a.review.Expires) || g.cloudflaredOwnerLocked(a.principal) != nil || a.review.Version != g.state.Version || a.review.ConfigVersion != g.cloudflaredVersionLocked() || a.review.IdentityVersion != g.state.Identity.Version() {
			if a.cancel != nil {
				a.cancel()
			}
			delete(g.cloudflared.plans, id)
		}
	}
}
func (g *Gateway) PreviewCloudflaredPreparation(ctx context.Context, p Principal, draft CloudflaredDraft) (CloudflaredReview, error) {
	if ctx == nil || ctx.Err() != nil {
		return CloudflaredReview{}, fail("cloudflared_cancelled")
	}
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	g.mu.Lock()
	if e := g.cloudflaredOwnerLocked(p); e != nil {
		g.mu.Unlock()
		return CloudflaredReview{}, e
	}
	c := g.cloudflared
	g.cloudflaredPruneLocked()
	if c == nil || draft.Version != g.state.Version || !namePattern.MatchString(draft.Name) || !namePattern.MatchString(draft.SourceService) || len(c.plans)+c.preparing >= 4 || len(g.state.Jobs) >= 10000 || g.cloudflaredVersionLocked() >= configurationMaxVersion {
		g.mu.Unlock()
		return CloudflaredReview{}, fail("cloudflared_unavailable")
	}
	if g.state.Cloudflared != nil {
		found := false
		for _, r := range g.state.Cloudflared.Services {
			if r.Name == draft.Name {
				found = true
				if r.OwnerID != p.Actor || r.IdentityEpoch != p.IdentityEpoch {
					g.mu.Unlock()
					return CloudflaredReview{}, fail("cloudflared_forbidden")
				}
			}
		}
		if !found && len(g.state.Cloudflared.Services) >= 16 {
			g.mu.Unlock()
			return CloudflaredReview{}, fail("cloudflared_limit")
		}
	}
	definition, source, e := g.cloudflaredSourceLocked(draft.SourceService, draft.TunnelID, draft.Hostname)
	if e != nil {
		g.mu.Unlock()
		return CloudflaredReview{}, e
	}
	iv, cv := g.state.Identity.Version(), g.cloudflaredVersionLocked()
	c.preparing++
	g.cloudflaredWorkers.Add(1)
	g.mu.Unlock()
	defer g.cloudflaredWorkers.Done()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	raw, e := c.credentials.ResolveCloudflaredCredential(ctx, draft.TunnelID)
	if e != nil {
		g.mu.Lock()
		c.preparing--
		g.mu.Unlock()
		return CloudflaredReview{}, fail("cloudflared_credentials_unavailable")
	}
	credential := cloudflaredCredentialHash(raw)
	clear(raw)
	e = c.component.ValidateIngress(ctx, definition)
	g.mu.Lock()
	defer g.mu.Unlock()
	c.preparing--
	if e != nil || ctx.Err() != nil {
		return CloudflaredReview{}, fail("cloudflared_validation_unavailable")
	}
	if g.cloudflaredOwnerLocked(p) != nil || g.cloudflared != c || g.state.Version != draft.Version || g.state.Identity.Version() != iv || g.cloudflaredVersionLocked() != cv {
		return CloudflaredReview{}, fail("cloudflared_conflict")
	}
	_, current, e := g.cloudflaredSourceLocked(draft.SourceService, draft.TunnelID, draft.Hostname)
	if e != nil || current != source {
		return CloudflaredReview{}, fail("cloudflared_conflict")
	}
	review := CloudflaredReview{ID: NewID(), Operation: cloudflaredPrepareOperation, Version: draft.Version, ConfigVersion: cv, IdentityVersion: iv, Name: draft.Name, SourceService: draft.SourceService, Definition: definition, Component: c.component.Metadata(), BlockedReason: cloudflaredLiveBlocked, Expires: g.now().UTC().Add(2 * time.Minute)}
	if p.authority.expires.Before(review.Expires) {
		review.Expires = p.authority.expires.UTC()
	}
	review.Digest = cloudflaredHash(struct {
		Review                                    CloudflaredReview
		Credential, Source, Owner, Epoch, Session string
	}{review, credential, source, p.Actor, p.IdentityEpoch, p.Session})
	c.plans[review.ID] = &cloudflaredApproval{review: review, principal: p, credential: credential, source: source}
	return review, nil
}
func (g *Gateway) cloudflaredApprovalLocked(p Principal, id string) (*cloudflaredApproval, error) {
	if e := g.cloudflaredOwnerLocked(p); e != nil {
		return nil, e
	}
	if g.cloudflared == nil {
		return nil, fail("cloudflared_unavailable")
	}
	a := g.cloudflared.plans[id]
	if a == nil || !sameAccountPrincipal(a.principal, p) || !g.now().Before(a.review.Expires) || a.review.Version != g.state.Version || a.review.ConfigVersion != g.cloudflaredVersionLocked() || a.review.IdentityVersion != g.state.Identity.Version() {
		return nil, fail("cloudflared_conflict")
	}
	_, source, e := g.cloudflaredSourceLocked(a.review.SourceService, a.review.Definition.TunnelID, a.review.Definition.Hostname)
	if e != nil || source != a.source {
		return nil, fail("cloudflared_conflict")
	}
	return a, nil
}
func (g *Gateway) CancelCloudflaredPreparation(p Principal, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.cloudflaredOwnerLocked(p); e != nil {
		return e
	}
	if g.cloudflared == nil {
		return fail("cloudflared_unavailable")
	}
	a := g.cloudflared.plans[id]
	if a == nil || !sameAccountPrincipal(a.principal, p) {
		return fail("cloudflared_conflict")
	}
	if a.cancel != nil {
		a.cancel()
	}
	delete(g.cloudflared.plans, id)
	return nil
}
func (g *Gateway) CloudflaredReceipt(p Principal, id string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.cloudflaredOwnerLocked(p); e != nil {
		return Job{}, e
	}
	if !validWOLHex(id, 48) {
		return Job{}, fail("cloudflared_invalid")
	}
	for _, j := range g.state.Jobs {
		if j.Operation == cloudflaredPrepareOperation && j.PlanID == id && j.Actor == p.Actor {
			return g.publicFileInitializationJob(j), nil
		}
	}
	return Job{}, fail("cloudflared_not_found")
}
func (g *Gateway) ExecuteCloudflaredPreparation(ctx context.Context, p Principal, id, key string) (Job, error) {
	if ctx == nil || ctx.Err() != nil {
		return Job{}, fail("cloudflared_cancelled")
	}
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	g.mu.Lock()
	if e := g.cloudflaredOwnerLocked(p); e != nil {
		g.mu.Unlock()
		return Job{}, e
	}
	if !validWOLHex(id, 48) || !strings.HasPrefix(key, "k-") || !validWOLHex(strings.TrimPrefix(key, "k-"), 32) {
		g.mu.Unlock()
		return Job{}, fail("cloudflared_invalid")
	}
	index := p.Actor + ":" + key
	used := g.state.Keys[index]
	for _, j := range g.state.Jobs {
		if j.ID == used || j.Operation == cloudflaredPrepareOperation && j.PlanID == id {
			if j.Operation == cloudflaredPrepareOperation && j.PlanID == id && j.Actor == p.Actor && j.ID == used {
				out := g.publicFileInitializationJob(j)
				g.mu.Unlock()
				return out, nil
			}
			g.mu.Unlock()
			return Job{}, fail("cloudflared_conflict")
		}
	}
	a, e := g.cloudflaredApprovalLocked(p, id)
	if e != nil {
		g.mu.Unlock()
		return Job{}, e
	}
	if used != "" || a.executing {
		g.mu.Unlock()
		return Job{}, fail("cloudflared_conflict")
	}
	c := g.cloudflared
	a.executing = true
	a.cancel = cancel
	g.cloudflaredWorkers.Add(1)
	g.mu.Unlock()
	defer g.cloudflaredWorkers.Done()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	raw, e := c.credentials.ResolveCloudflaredCredential(ctx, a.review.Definition.TunnelID)
	credential := cloudflaredCredentialHash(raw)
	clear(raw)
	if e == nil && credential == a.credential {
		e = c.component.ValidateIngress(ctx, a.review.Definition)
	} else {
		e = fail("cloudflared_credentials_unavailable")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if current := c.plans[id]; current == a {
		a.executing = false
		a.cancel = nil
	}
	if e != nil || ctx.Err() != nil {
		return Job{}, fail("cloudflared_validation_unavailable")
	}
	current, check := g.cloudflaredApprovalLocked(p, id)
	if check != nil || current != a || g.cloudflared != c {
		return Job{}, fail("cloudflared_conflict")
	}
	// Final authority/source/identity checks above linearize the config approval.
	// Native work and private resolver run outside g.mu; no live effect follows.
	review := a.review
	job := Job{Operation: cloudflaredPrepareOperation, Service: review.Name, PlanID: id, ID: NewID(), Actor: p.Actor, Digest: review.Digest, Status: "succeeded", Version: g.state.Version, At: g.now().UTC()}
	next := clone(g.state)
	if next.Schema < cloudflaredFeatureSchema {
		next.Schema = cloudflaredFeatureSchema
	}
	if next.Cloudflared == nil {
		next.Cloudflared = &cloudflaredDisk{Services: []cloudflaredRecord{}}
	}
	next.Cloudflared.Version++
	record := cloudflaredRecord{Name: review.Name, SourceService: review.SourceService, Definition: review.Definition, Revision: next.Cloudflared.Version, OwnerID: p.Actor, IdentityEpoch: p.IdentityEpoch, CredentialSHA256: a.credential, ComponentSHA256: review.Component.SHA256, SourceSHA256: a.source, PlanID: id, JobID: job.ID, Digest: job.Digest}
	replaced := false
	for i, r := range next.Cloudflared.Services {
		if r.Name == record.Name {
			next.Cloudflared.Services[i] = record
			replaced = true
		}
	}
	if !replaced {
		next.Cloudflared.Services = append(next.Cloudflared.Services, record)
	}
	next.Jobs = append(next.Jobs, job)
	next.Keys[index] = job.ID
	next.Audit = append(next.Audit, Audit{JobID: job.ID, Actor: p.Actor, Action: cloudflaredPrepareOperation, Digest: job.Digest, Status: "succeeded", Service: review.Name, At: job.At})
	raw, e = json.Marshal(next)
	if e != nil || len(raw) > stateMaxBytes || len(next.Jobs) > 10000 || len(next.Keys) > 10000 || len(next.Audit) > 20000 || validateCloudflaredState(next) != nil {
		return Job{}, fail("cloudflared_limit")
	}
	delete(c.plans, id)
	if e = g.writer.Save(next); e != nil {
		g.fence(next)
		return g.publicFileInitializationJob(g.fileInitializationJobLocked(job.ID)), fail("cloudflared_storage_uncertain")
	}
	g.state = next
	g.cloudflaredLivePruneLocked()
	return g.publicFileInitializationJob(job), nil
}
func (g *Gateway) CloudflaredStatus(p Principal) (CloudflaredState, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.cloudflaredOwnerLocked(p); e != nil {
		return CloudflaredState{}, e
	}
	g.cloudflaredLivePruneLocked()
	v := CloudflaredState{Version: g.state.Version, ConfigVersion: g.cloudflaredVersionLocked(), BlockedReason: cloudflaredLiveBlocked, Services: []CloudflaredServiceState{}}
	if g.cloudflared != nil {
		v.ComponentAvailable = true
		v.Component = g.cloudflared.component.Metadata()
		if g.cloudflared.live != nil && v.Component.Modified && g.cloudflaredLiveOwnerLocked(p) == nil {
			if cloudflaredmanager.ValidateEdgeCA(g.cloudflared.live.trust) == nil {
				v.LiveAvailable = true
				v.BlockedReason = ""
			} else {
				v.BlockedReason = "cloudflared_trust_unavailable"
			}
		}
	}
	if g.state.Cloudflared != nil {
		for _, r := range g.state.Cloudflared.Services {
			if r.OwnerID != p.Actor || r.IdentityEpoch != p.IdentityEpoch {
				continue
			}
			runtime, reason := "unavailable", cloudflaredLiveBlocked
			for _, j := range g.state.Jobs {
				if j.ID == r.JobID && j.Status == "unknown" {
					runtime = "unknown"
					reason = "persistence_uncertain"
				}
			}
			if g.cloudflared != nil && g.cloudflared.live != nil {
				reason = "provider_connectivity_unverified"
				runtime = "closed"
				for _, j := range g.state.Jobs {
					if j.Service == r.Name && (j.Operation == cloudflaredStartOperation || j.Operation == cloudflaredStopOperation) && j.Status == "unknown" {
						runtime = "unknown"
						reason = j.Code
					}
				}
				if g.cloudflared.live.runs[r.Name] != nil {
					runtime = "not_connected"
					reason = "provider_connectivity_unverified"
				}
			}
			if runtime == "closed" && g.cloudflaredLiveSourceLocked(r) != nil {
				reason = "cloudflared_source_invalid"
			}
			v.Services = append(v.Services, CloudflaredServiceState{Name: r.Name, SourceService: r.SourceService, Definition: r.Definition, Revision: r.Revision, Runtime: runtime, BlockedReason: reason, PlanID: r.PlanID, JobID: r.JobID, Digest: r.Digest})
		}
	}
	return v, nil
}

// StartCloudflared is deliberately unavailable. A future live runner needs a
// separate typed approval operation; cloudflared.prepare NEVER grants live
// execution authority, even after source/telemetry gates are resolved.
func (g *Gateway) StartCloudflared(p Principal, name string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.cloudflaredOwnerLocked(p); e != nil {
		return Job{}, e
	}
	return Job{}, fail("cloudflared_live_unavailable")
}
func (g *Gateway) cancelCloudflaredLocked() {
	if g.cloudflared != nil {
		g.cloudflared.cancel()
		if g.cloudflared.live != nil {
			for name := range g.cloudflared.live.runs {
				g.stopCloudflaredRunLocked(name)
			}
			clear(g.cloudflared.live.trust)
			clear(g.cloudflared.live.plans)
		}
		for _, a := range g.cloudflared.plans {
			if a.cancel != nil {
				a.cancel()
			}
		}
		clear(g.cloudflared.plans)
	}
}
