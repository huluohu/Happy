package core

import (
	"bytes"
	"context"
	"happy.local/happy/internal/cloudflaredmanager"
	"time"
)

// LoadCloudflaredEdgeTrust snapshots an explicit operator-private public CA
// bundle. The caller owns and clears the copy; it is not a filename in a DTO.
func LoadCloudflaredEdgeTrust(path string) ([]byte, error) {
	raw, e := readLocalPrivateInput(path, 128<<10)
	if e != nil {
		return nil, fail("cloudflared_trust_unavailable")
	}
	if cloudflaredmanager.ValidateEdgeCA(raw) != nil {
		clear(raw)
		return nil, fail("cloudflared_trust_unavailable")
	}
	return raw, nil
}

const cloudflaredStartOperation = "cloudflared.start"
const cloudflaredStopOperation = "cloudflared.stop"

type CloudflaredLiveDraft struct {
	Operation     string `json:"operation"`
	Name          string `json:"name"`
	ConfigVersion uint64 `json:"configVersion"`
}
type CloudflaredLiveReview struct {
	RunID           string                        `json:"runID,omitempty"`
	ID              string                        `json:"id"`
	Operation       string                        `json:"operation"`
	Name            string                        `json:"name"`
	Version         uint64                        `json:"version"`
	ConfigVersion   uint64                        `json:"configVersion"`
	IdentityVersion uint64                        `json:"identityVersion"`
	SourceService   string                        `json:"sourceService"`
	Definition      cloudflaredmanager.Definition `json:"definition"`
	ComponentSHA256 string                        `json:"componentSHA256"`
	TrustSHA256     string                        `json:"trustSHA256"`
	Expires         time.Time                     `json:"expires"`
	Digest          string                        `json:"digest"`
}
type cloudflaredLiveApproval struct {
	review    CloudflaredLiveReview
	principal Principal
	record    cloudflaredRecord
}
type cloudflaredLiveController struct {
	launch    cloudflaredLaunch
	runs      map[string]*cloudflaredRun
	trust     []byte
	trustHash string
	plans     map[string]cloudflaredLiveApproval
}

// ConfigureCloudflaredEdgeTrust is explicit native startup setup only. It does
// not execute a prepared service, authorize an owner, or create a live journal.
func (g *Gateway) ConfigureCloudflaredEdgeTrust(raw []byte) error {
	if cloudflaredmanager.ValidateEdgeCA(raw) != nil {
		return fail("cloudflared_trust_unavailable")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.cloudflared == nil || g.cloudflared.live != nil || !g.cloudflared.component.Metadata().Modified {
		return fail("cloudflared_unavailable")
	}
	g.cloudflared.live = &cloudflaredLiveController{trust: bytes.Clone(raw), trustHash: cloudflaredCredentialHash(raw), plans: map[string]cloudflaredLiveApproval{}, runs: map[string]*cloudflaredRun{}, launch: func(ctx context.Context, d cloudflaredmanager.Definition, c cloudflaredmanager.Credential, ca []byte) (cloudflaredChild, error) {
		p, e := g.cloudflared.component.component.Start(ctx, d, c, ca)
		if e != nil {
			return nil, e
		}
		return nativeCloudflaredChild{p}, nil
	}}
	c := g.cloudflared
	g.cloudflaredWorkers.Add(1)
	go func() {
		defer g.cloudflaredWorkers.Done()
		tick := time.NewTicker(25 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-c.ctx.Done():
				return
			case <-tick.C:
				g.mu.Lock()
				g.cloudflaredLivePruneLocked()
				g.mu.Unlock()
			}
		}
	}()
	return nil
}
func (g *Gateway) cloudflaredLiveOwnerLocked(p Principal) error {
	if e := g.cloudflaredOwnerLocked(p); e != nil {
		return e
	}
	if !g.liveAuthorityLocked(p) || !p.authority.issued {
		return fail("cloudflared_forbidden")
	}
	return nil
}
func (g *Gateway) cloudflaredPreparedRecordLocked(p Principal, name string) (cloudflaredRecord, error) {
	if g.state.Cloudflared != nil {
		for _, r := range g.state.Cloudflared.Services {
			if r.Name == name && r.OwnerID == p.Actor && r.IdentityEpoch == p.IdentityEpoch {
				return r, nil
			}
		}
	}
	return cloudflaredRecord{}, fail("cloudflared_not_found")
}
func (g *Gateway) cloudflaredLiveSourceLocked(r cloudflaredRecord) error {
	_, source, e := g.cloudflaredSourceLocked(r.SourceService, r.Definition.TunnelID, r.Definition.Hostname)
	if e != nil || source != r.SourceSHA256 || g.runtime[r.SourceService] != "listening" {
		return fail("cloudflared_source_invalid")
	}
	return nil
}
func (g *Gateway) PreviewCloudflaredLive(p Principal, d CloudflaredLiveDraft) (CloudflaredLiveReview, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.cloudflaredLiveOwnerLocked(p); e != nil {
		return CloudflaredLiveReview{}, e
	}
	if g.cloudflared == nil || g.cloudflared.live == nil {
		return CloudflaredLiveReview{}, fail("cloudflared_unavailable")
	}
	g.cloudflaredLivePruneLocked()
	live := g.cloudflared.live
	if d.Operation != cloudflaredStartOperation && d.Operation != cloudflaredStopOperation {
		return CloudflaredLiveReview{}, fail("cloudflared_invalid")
	}
	if d.ConfigVersion != g.cloudflaredVersionLocked() || len(live.plans) >= 4 {
		return CloudflaredLiveReview{}, fail("cloudflared_conflict")
	}
	r, e := g.cloudflaredPreparedRecordLocked(p, d.Name)
	if e != nil {
		return CloudflaredLiveReview{}, e
	}
	if e = g.cloudflaredLiveSourceLocked(r); e != nil {
		return CloudflaredLiveReview{}, e
	}
	if d.Operation == cloudflaredStopOperation {
		run := live.runs[d.Name]
		if run == nil || !sameAccountPrincipal(run.principal, p) {
			return CloudflaredLiveReview{}, fail("cloudflared_conflict")
		}
	} else if live.runs[d.Name] != nil {
		return CloudflaredLiveReview{}, fail("cloudflared_conflict")
	}
	metadata := g.cloudflared.component.Metadata()
	if !metadata.Modified || r.ComponentSHA256 != metadata.SHA256 || cloudflaredmanager.ValidateEdgeCA(live.trust) != nil {
		return CloudflaredLiveReview{}, fail("cloudflared_unavailable")
	}
	review := CloudflaredLiveReview{ID: NewID(), Operation: d.Operation, Name: d.Name, Version: g.state.Version, ConfigVersion: d.ConfigVersion, IdentityVersion: g.state.Identity.Version(), SourceService: r.SourceService, Definition: r.Definition, ComponentSHA256: metadata.SHA256, TrustSHA256: live.trustHash, Expires: g.now().UTC().Add(2 * time.Minute)}
	if p.authority.expires.Before(review.Expires) {
		review.Expires = p.authority.expires.UTC()
	}
	if d.Operation == cloudflaredStopOperation {
		review.RunID = live.runs[d.Name].id
	}
	review.Digest = cloudflaredHash(struct {
		Review         CloudflaredLiveReview
		Record         cloudflaredRecord
		Owner, Session string
	}{review, r, p.Actor, p.Session})
	live.plans[review.ID] = cloudflaredLiveApproval{review, p, r}
	return review, nil
}
func (g *Gateway) cloudflaredLivePruneLocked() {
	if g.cloudflared == nil || g.cloudflared.live == nil {
		return
	}
	for name, r := range g.cloudflared.live.runs {
		current, e := g.cloudflaredPreparedRecordLocked(r.principal, name)
		if e != nil || current != r.record || r.child.Exited() || g.closed || g.state.WriteBlocked || g.cloudflaredLiveOwnerLocked(r.principal) != nil || r.version != g.state.Version || g.cloudflaredLiveSourceLocked(r.record) != nil {
			g.stopCloudflaredRunLocked(name)
		}
	}
	for id, a := range g.cloudflared.live.plans {
		if a.review.Operation == cloudflaredStopOperation {
			r := g.cloudflared.live.runs[a.review.Name]
			if r == nil || r.id != a.review.RunID {
				delete(g.cloudflared.live.plans, id)
				continue
			}
		}
		if g.cloudflaredLiveOwnerLocked(a.principal) != nil || !g.now().Before(a.review.Expires) || a.review.Version != g.state.Version || a.review.ConfigVersion != g.cloudflaredVersionLocked() || a.review.IdentityVersion != g.state.Identity.Version() || g.cloudflaredLiveSourceLocked(a.record) != nil {
			delete(g.cloudflared.live.plans, id)
		}
	}
}

func (g *Gateway) CancelCloudflaredLive(p Principal, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.cloudflaredLiveOwnerLocked(p); e != nil {
		return e
	}
	if g.cloudflared == nil || g.cloudflared.live == nil {
		return fail("cloudflared_unavailable")
	}
	if !validWOLHex(id, 48) {
		return fail("cloudflared_invalid")
	}
	a, ok := g.cloudflared.live.plans[id]
	if !ok || !sameAccountPrincipal(a.principal, p) {
		return fail("cloudflared_conflict")
	}
	delete(g.cloudflared.live.plans, id)
	return nil
}
func (g *Gateway) CloudflaredLiveReceipt(p Principal, id string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.cloudflaredLiveOwnerLocked(p); e != nil {
		return Job{}, e
	}
	if !validWOLHex(id, 48) {
		return Job{}, fail("cloudflared_invalid")
	}
	for _, j := range g.state.Jobs {
		if (j.Operation == cloudflaredStartOperation || j.Operation == cloudflaredStopOperation) && j.PlanID == id && j.Actor == p.Actor {
			return g.publicFileInitializationJob(j), nil
		}
	}
	return Job{}, fail("cloudflared_not_found")
}
