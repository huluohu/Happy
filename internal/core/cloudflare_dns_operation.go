package core

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"happy.local/happy/internal/ddnscloudflare"
	"sync"
	"time"
)

const cloudflareDNSUpdateOperation = "ddns.cloudflare_update"

// CloudflareDNSReview is an explicit GET observation followed by a separate,
// session-bound opportunity to consent to one content-only remote mutation.
type CloudflareDNSReview struct {
	ID              string    `json:"id"`
	Operation       string    `json:"operation"`
	Service         string    `json:"service"`
	Version         uint64    `json:"version"`
	IdentityVersion uint64    `json:"identityVersion"`
	Digest          string    `json:"digest"`
	Expires         time.Time `json:"expires"`
	Provider        string    `json:"provider"`
	Origin          string    `json:"origin"`
	CredentialRef   string    `json:"credentialRef"`
	ZoneID          string    `json:"zoneId"`
	RecordID        string    `json:"recordId"`
	RecordName      string    `json:"recordName"`
	RecordType      string    `json:"recordType"`
	Before          string    `json:"before"`
	After           string    `json:"after"`
	ObservedAt      time.Time `json:"observedAt"`
	NoOp            bool      `json:"noOp"`
	ExternalCAS     bool      `json:"externalCAS"`
}

type cloudflareDNSApproval struct {
	review      CloudflareDNSReview
	principal   Principal
	spec        Spec
	incarnation string
}
type cloudflareDNSRead struct {
	principal Principal
	version   uint64
	cancel    context.CancelFunc
}
type cloudflareDNSController struct {
	credentials *CloudflareDNSCredentials
	plans       map[string]*cloudflareDNSApproval
	reads       map[*cloudflareDNSRead]bool
	workers     sync.WaitGroup
	last        time.Time
}

func (g *Gateway) ConfigureCloudflareDNS(c *CloudflareDNSCredentials) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.cloudflareDNS != nil || c == nil || len(c.cloudflareDNSCredentialRefs()) == 0 {
		return fail("cloudflare_dns_unavailable")
	}
	g.cloudflareDNS = &cloudflareDNSController{credentials: c, plans: map[string]*cloudflareDNSApproval{}, reads: map[*cloudflareDNSRead]bool{}, last: g.now()}
	return nil
}
func (g *Gateway) pruneCloudflareDNSLocked() {
	a := g.cloudflareDNS
	if a == nil {
		return
	}
	now := g.now()
	rollback := now.Before(a.last)
	a.last = now
	for r := range a.reads {
		if g.closed || g.state.WriteBlocked || rollback || r.version != g.state.Version || g.cloudflareDNSOwnerLocked(r.principal) != nil {
			r.cancel()
		}
	}
	for id, p := range a.plans {
		_, exists := g.plans[id]
		if !exists || g.closed || g.state.WriteBlocked || rollback || !now.Before(p.review.Expires) || p.review.Version != g.state.Version || g.cloudflareDNSOwnerLocked(p.principal) != nil {
			delete(a.plans, id)
			delete(g.plans, id)
		}
	}
}
func (g *Gateway) PreviewCloudflareDNS(ctx context.Context, p Principal, name string, readConsent bool) (CloudflareDNSReview, error) {
	bad := func(code string) (CloudflareDNSReview, error) { return CloudflareDNSReview{}, fail(code) }
	if ctx == nil || ctx.Err() != nil || !readConsent {
		return bad("invalid_input")
	}
	g.mu.Lock()
	if e := g.cloudflareDNSOwnerLocked(p); e != nil {
		g.mu.Unlock()
		return CloudflareDNSReview{}, e
	}
	g.pruneCloudflareDNSLocked()
	a := g.cloudflareDNS
	if g.closed || g.state.WriteBlocked || a == nil {
		g.mu.Unlock()
		return bad("cloudflare_dns_unavailable")
	}
	if len(a.reads) >= 2 || len(g.plans)+len(a.reads) >= 256 {
		g.mu.Unlock()
		return bad("capacity")
	}
	var spec Spec
	for _, s := range g.state.Services {
		if s.Name == name && s.CloudflareDNS != nil {
			spec = copySpec(s)
			break
		}
	}
	if spec.CloudflareDNS == nil || !spec.Enabled {
		g.mu.Unlock()
		return bad("cloudflare_dns_unavailable")
	}
	c := *spec.CloudflareDNS
	if g.cloudflareDNSUnresolvedLocked(c.ZoneID, c.RecordID) {
		g.mu.Unlock()
		return bad("cloudflare_dns_unknown_fenced")
	}
	h, inc, e := a.credentials.resolveCloudflareDNSCredential(ctx, c.CredentialRef, c.ZoneID)
	if e != nil {
		g.mu.Unlock()
		return bad("cloudflare_dns_unavailable")
	}
	deadline := time.Now().Add(2 * time.Second)
	if p.authority.expires.Before(deadline) {
		deadline = p.authority.expires
	}
	if d, ok := g.deviceSourceExpiryLocked(p.authority); ok && d.Before(deadline) {
		deadline = d
	}
	call, cancel := context.WithDeadline(ctx, deadline)
	r := &cloudflareDNSRead{p, g.state.Version, cancel}
	a.reads[r] = true
	a.workers.Add(1)
	version := g.state.Version
	identityVersion := g.state.Identity.Version()
	started := g.now()
	g.mu.Unlock()
	defer a.workers.Done()
	defer cancel()
	record := ddnscloudflare.Record{ZoneID: c.ZoneID, RecordID: c.RecordID, Name: c.RecordName, Type: c.RecordType}
	observed, readErr := h.Read(call, record)
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(a.reads, r)
	if call.Err() != nil || readErr != nil {
		return bad("cloudflare_dns_read_failed")
	}
	g.pruneCloudflareDNSLocked()
	if g.closed || g.now().Before(started) || g.state.Version != version || g.cloudflareDNSOwnerLocked(p) != nil {
		return bad("approval_stale")
	}
	// Auto state commits do not advance the public configuration version.
	// Recheck the target after the unlocked GET before publishing an approval.
	if g.cloudflareDNSUnresolvedLocked(c.ZoneID, c.RecordID) {
		return bad("cloudflare_dns_unknown_fenced")
	}
	_, currentInc, e := a.credentials.resolveCloudflareDNSCredential(ctx, c.CredentialRef, c.ZoneID)
	if e != nil || currentInc != inc {
		return bad("approval_stale")
	}
	if observed.Record != record || ddnscloudflare.ValidateContent(record, observed.Content) != nil {
		return bad("cloudflare_dns_read_failed")
	}
	if len(g.plans) >= 256 {
		return bad("capacity")
	}
	var nonce [24]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return bad("cloudflare_dns_unavailable")
	}
	expires := g.now().Add(2 * time.Minute)
	if p.authority.expires.Before(expires) {
		expires = p.authority.expires
	}
	if d, ok := g.deviceSourceExpiryLocked(p.authority); ok && d.Before(expires) {
		expires = d
	}
	out := CloudflareDNSReview{ID: hex.EncodeToString(nonce[:]), Operation: cloudflareDNSUpdateOperation, Service: name, Version: version, IdentityVersion: identityVersion, Expires: expires, Provider: c.Provider, Origin: "https://api.cloudflare.com", CredentialRef: c.CredentialRef, ZoneID: c.ZoneID, RecordID: c.RecordID, RecordName: c.RecordName, RecordType: c.RecordType, Before: observed.Content, After: c.Content, ObservedAt: g.now().UTC(), NoOp: observed.Content == c.Content, ExternalCAS: false}
	out.Digest = cloudflareDNSIntentDigest(name, version, cloudflareIntentForReview(&cloudflareDNSApproval{review: out, spec: spec}))
	a.plans[out.ID] = &cloudflareDNSApproval{out, p, spec, inc}
	g.plans[out.ID] = Plan{ID: out.ID, Operation: cloudflareDNSUpdateOperation, Version: version, Expires: expires, Digest: out.Digest, After: spec, authority: p.authority, Actor: p.Actor, Session: p.Session, IdentityVersion: identityVersion}
	return out, nil
}

// A clock reversal observed at a transaction boundary irrevocably retires the
// old RAM approvals, even if the clock moves forward before the next request.
func (g *Gateway) retireCloudflareDNSClockLocked() {
	a := g.cloudflareDNS
	if a == nil {
		return
	}
	for active := range a.reads {
		active.cancel()
	}
	for id := range a.plans {
		delete(g.plans, id)
	}
	clear(a.plans)
}
