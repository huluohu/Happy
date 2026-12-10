package core

import (
	"context"
	"encoding/json"
	"happy.local/happy/internal/ddnscloudflare"
	"time"
)

func cloudflareIntentForReview(a *cloudflareDNSApproval) *CloudflareDNSIntent {
	c := a.spec.CloudflareDNS
	return &CloudflareDNSIntent{Provider: c.Provider, CredentialRef: c.CredentialRef, ZoneID: c.ZoneID, RecordID: c.RecordID, RecordName: c.RecordName, RecordType: c.RecordType, Before: a.review.Before, After: c.Content, ConfigDigest: digest(a.spec)}
}
func (g *Gateway) cloudflareDNSUnresolvedLocked(zone, record string) bool {
	if g.autoDNSTargetFencedLocked(zone, record) {
		return true
	}
	for _, j := range g.state.Jobs {
		if j.CloudflareDNS != nil && j.CloudflareDNS.ZoneID == zone && j.CloudflareDNS.RecordID == record && (j.Status == "running" || j.Status == "unknown") {
			return true
		}
	}
	return false
}
func (g *Gateway) cloudflareReceiptLocked(p Principal, planID, key string) (Job, error) {
	if !validWOLHex(planID, 48) || len(key) < 3 || len(key) > 128 {
		return Job{}, fail("invalid_input")
	}
	id, exists := g.state.Keys[p.Actor+":"+key]
	if !exists {
		return Job{}, fail("cloudflare_dns_receipt_missing")
	}
	for _, j := range g.state.Jobs {
		if j.ID == id {
			if j.Operation != cloudflareDNSUpdateOperation || j.PlanID != planID || j.Actor != p.Actor {
				return Job{}, fail("idempotency_conflict")
			}
			return cloneJob(j), nil
		}
	}
	return Job{}, fail("cloudflare_dns_receipt_missing")
}
func (g *Gateway) CloudflareDNSReceipt(p Principal, planID, key string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.cloudflareDNSOwnerLocked(p); e != nil {
		return Job{}, e
	}
	return g.cloudflareReceiptLocked(p, planID, key)
}
func cloudflareTerminal(s diskState, id, status, code string, at time.Time) diskState {
	for i := range s.Jobs {
		j := &s.Jobs[i]
		if j.ID != id {
			continue
		}
		j.Status = status
		j.Code = code
		at = at.UTC()
		if at.Before(j.At) {
			at = j.At
		}
		s.Audit = append(s.Audit, Audit{JobID: id, Actor: j.Actor, Action: j.Operation, Digest: j.Digest, Status: status, At: at, Service: j.Service, CloudflareDNS: copyCloudflareDNSIntent(j.CloudflareDNS)})
		break
	}
	return s
}
func (g *Gateway) finishCloudflareDNSLocked(id, status, code string) {
	candidate := cloudflareTerminal(clone(g.state), id, status, code, g.now())
	err := validateCloudflareDNSEvidenceState(candidate)
	if err == nil && !g.state.WriteBlocked {
		err = g.writer.Save(candidate)
	}
	if err != nil || g.state.WriteBlocked {
		for i := range candidate.Jobs {
			if candidate.Jobs[i].ID == id {
				candidate.Jobs[i].Status = "unknown"
				candidate.Jobs[i].Code = "persistence_uncertain"
			}
		}
		for i := len(candidate.Audit) - 1; i >= 0; i-- {
			if candidate.Audit[i].JobID == id {
				candidate.Audit[i].Status = "unknown"
				break
			}
		}
		candidate.WriteBlocked = true
	}
	g.state = candidate
	g.pruneCloudflareDNSLocked()
}
func (g *Gateway) ExecuteCloudflareDNS(ctx context.Context, p Principal, planID, key, confirm string) (Job, error) {
	if ctx == nil || ctx.Err() != nil {
		return Job{}, fail("cloudflare_dns_request_expired")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.cloudflareDNSOwnerLocked(p); e != nil {
		return Job{}, e
	}
	if ctx.Err() != nil {
		return Job{}, fail("cloudflare_dns_request_expired")
	}
	if !validWOLHex(planID, 48) || confirm != planID || len(key) < 3 || len(key) > 128 {
		return Job{}, fail("invalid_input")
	}
	if _, exists := g.state.Keys[p.Actor+":"+key]; exists {
		return g.cloudflareReceiptLocked(p, planID, key)
	}
	g.pruneCloudflareDNSLocked()
	a := g.cloudflareDNS
	if g.closed || a == nil {
		return Job{}, fail("cloudflare_dns_unavailable")
	}
	if g.state.WriteBlocked {
		return Job{}, fail("recovery_required")
	}
	approval := a.plans[planID]
	stored, exists := g.plans[planID]
	if approval == nil || !exists || stored.Cancelled {
		return Job{}, fail("plan_missing")
	}
	if approval.principal.authority != p.authority || approval.principal.Session != p.Session || approval.principal.Actor != p.Actor {
		return Job{}, fail("approval_binding")
	}
	if approval.review.Version != g.state.Version || !g.now().Before(approval.review.Expires) {
		return Job{}, fail("approval_stale")
	}
	if approval.review.NoOp {
		return Job{}, fail("ddns_noop")
	}
	c := approval.spec.CloudflareDNS
	if g.cloudflareDNSUnresolvedLocked(c.ZoneID, c.RecordID) {
		return Job{}, fail("cloudflare_dns_unknown_fenced")
	}
	if len(a.reads) >= 2 || len(g.state.Jobs) >= 10000 || len(g.state.Keys) >= 10000 {
		return Job{}, fail("capacity")
	}
	handle, inc, e := a.credentials.resolveCloudflareDNSCredential(ctx, c.CredentialRef, c.ZoneID)
	if e != nil || inc != approval.incarnation {
		return Job{}, fail("approval_stale")
	}
	intent := cloudflareIntentForReview(approval)
	if approval.review.Digest != cloudflareDNSIntentDigest(approval.review.Service, approval.review.Version, intent) {
		return Job{}, fail("approval_stale")
	}
	if ctx.Err() != nil {
		return Job{}, fail("cloudflare_dns_request_expired")
	}
	deadline := time.Now().Add(2 * time.Second)
	if p.authority.expires.Before(deadline) {
		deadline = p.authority.expires
	}
	if d, ok := g.deviceSourceExpiryLocked(p.authority); ok && d.Before(deadline) {
		deadline = d
	}
	run, cancel := context.WithDeadline(context.Background(), deadline)
	j := Job{Operation: cloudflareDNSUpdateOperation, Service: approval.review.Service, PlanID: planID, ID: NewID(), Actor: p.Actor, Digest: approval.review.Digest, Status: "running", Version: g.state.Version, At: g.now().UTC(), CloudflareDNS: intent}
	candidate := clone(g.state)
	candidate.Jobs = append(candidate.Jobs, j)
	candidate.Keys[p.Actor+":"+key] = j.ID
	if candidate.Schema < 35 {
		candidate.Schema = 35
	}
	candidate.Audit = append(candidate.Audit, Audit{JobID: j.ID, Actor: j.Actor, Action: j.Operation, Digest: j.Digest, Status: j.Status, At: j.At, Service: j.Service, CloudflareDNS: copyCloudflareDNSIntent(intent)})
	if e = validateCloudflareDNSEvidenceState(candidate); e != nil {
		cancel()
		return Job{}, e
	}
	// Preflight size is not a reservation: later terminal Save failure remains unknown.
	check := cloudflareTerminal(clone(candidate), j.ID, "unknown", "ddns_provider_unknown", g.now())
	raw, e := json.Marshal(check)
	if e != nil || len(raw) > stateMaxBytes {
		cancel()
		return Job{}, fail("capacity")
	}
	// Serialization can be expensive; retain a final pre-consumption check.
	if g.now().Before(a.last) {
		g.retireCloudflareDNSClockLocked()
		cancel()
		return Job{}, fail("cloudflare_dns_request_expired")
	}

	_, preInc, preErr := a.credentials.resolveCloudflareDNSCredential(run, c.CredentialRef, c.ZoneID)
	if ctx.Err() != nil || run.Err() != nil || !g.now().Before(approval.review.Expires) || g.cloudflareDNSOwnerLocked(p) != nil || preErr != nil || preInc != inc {
		cancel()
		return Job{}, fail("cloudflare_dns_request_expired")
	}
	delete(a.plans, planID)
	delete(g.plans, planID)
	if e = g.writer.Save(candidate); e != nil {
		cancel()
		candidate = cloudflareTerminal(candidate, j.ID, "unknown", "persistence_uncertain", g.now())
		candidate.WriteBlocked = true
		g.state = candidate
		g.pruneCloudflareDNSLocked()
		return Job{}, fail("outcome_unknown")
	}
	g.state = candidate
	if g.now().Before(a.last) {
		g.retireCloudflareDNSClockLocked()
		cancel()
		g.finishCloudflareDNSLocked(j.ID, "unknown", "ddns_provider_unknown")
		return Job{}, fail("cloudflare_dns_request_expired")
	}
	// Final admission gate after durable ACK. After publication below, the job
	// intentionally no longer inherits the HTTP request lifetime.
	_, latest, credentialErr := a.credentials.resolveCloudflareDNSCredential(run, c.CredentialRef, c.ZoneID)
	if ctx.Err() != nil || run.Err() != nil || !g.now().Before(approval.review.Expires) || g.cloudflareDNSOwnerLocked(p) != nil || credentialErr != nil || latest != inc {
		cancel()
		g.finishCloudflareDNSLocked(j.ID, "unknown", "ddns_provider_unknown")
		return Job{}, fail("cloudflare_dns_request_expired")
	}
	active := &cloudflareDNSRead{principal: p, version: g.state.Version, cancel: cancel}
	a.reads[active] = true
	a.workers.Add(1)
	go g.runCloudflareDNS(a, active, approval, j, run, handle)
	return cloneJob(j), nil
}
func (g *Gateway) runCloudflareDNS(a *cloudflareDNSController, active *cloudflareDNSRead, approval *cloudflareDNSApproval, j Job, ctx context.Context, handle *cloudflareDNSCredentialHandle) {
	status, code := "unknown", "ddns_provider_unknown"
	defer a.workers.Done()
	defer active.cancel()
	defer func() {
		if recover() != nil {
			status, code = "unknown", "ddns_provider_unknown"
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		delete(a.reads, active)
		if g.closed || ctx.Err() != nil || g.state.WriteBlocked || g.state.Version != j.Version || g.cloudflareDNSOwnerLocked(active.principal) != nil {
			status, code = "unknown", "ddns_provider_unknown"
		}
		g.finishCloudflareDNSLocked(j.ID, status, code)
	}()
	g.mu.Lock()
	c := approval.spec.CloudflareDNS
	_, inc, e := a.credentials.resolveCloudflareDNSCredential(ctx, c.CredentialRef, c.ZoneID)
	ready := !g.closed && !g.state.WriteBlocked && ctx.Err() == nil && g.state.Version == j.Version && g.cloudflareDNSOwnerLocked(active.principal) == nil && e == nil && inc == approval.incarnation
	g.mu.Unlock()
	if !ready {
		return
	}
	record := ddnscloudflare.Record{ZoneID: c.ZoneID, RecordID: c.RecordID, Name: c.RecordName, Type: c.RecordType}
	observed, e := handle.Update(ctx, record, c.Content)
	if e == nil && observed.Record == record && observed.Content == c.Content {
		status, code = "succeeded", "ddns_provider_response_verified"
	}
}

// These DTOs freeze the independent transport contract, not operational readiness.
type CloudflareDNSUnresolvedView struct {
	ID         string    `json:"id"`
	Service    string    `json:"service"`
	RecordName string    `json:"recordName"`
	RecordType string    `json:"recordType"`
	After      string    `json:"after"`
	At         time.Time `json:"at"`
}

type CloudflareDNSCapability struct {
	Available        bool                          `json:"available"`
	Provider         string                        `json:"provider"`
	Credentials      []CloudflareDNSCredentialRef  `json:"credentials"`
	MaxConcurrent    int                           `json:"maxConcurrent"`
	RecentUnresolved []CloudflareDNSUnresolvedView `json:"recentUnresolved,omitempty"`
}
type CloudflareDNSReadCurrent struct {
	JobID             string    `json:"jobId"`
	OperationStatus   string    `json:"operationStatus"`
	ObservedAt        time.Time `json:"observedAt"`
	Content           string    `json:"content"`
	MatchesTarget     bool      `json:"matchesTarget"`
	HistoricalOutcome string    `json:"historicalOutcome"`
}

func (g *Gateway) CheckCloudflareDNSOwner(p Principal) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cloudflareDNSOwnerLocked(p)
}
func (g *Gateway) CloudflareDNSDescriptor(p Principal) (CloudflareDNSCapability, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.cloudflareDNSOwnerLocked(p); e != nil {
		return CloudflareDNSCapability{}, e
	}
	if g.closed {
		return CloudflareDNSCapability{}, fail("closed")
	}
	out := CloudflareDNSCapability{Provider: "cloudflare-v1", Credentials: []CloudflareDNSCredentialRef{}, MaxConcurrent: 2}
	if g.cloudflareDNS != nil {
		out.Credentials = g.cloudflareDNS.credentials.cloudflareDNSCredentialRefs()
		out.Available = len(out.Credentials) > 0
		if out.Available && !g.state.WriteBlocked {
			configured := make(map[string]string)
			for _, spec := range g.state.Services {
				if spec.Enabled && spec.CloudflareDNS != nil {
					configured[spec.Name] = digest(spec)
				}
			}
			for i := len(g.state.Jobs) - 1; i >= 0 && len(out.RecentUnresolved) < 8; i-- {
				j := g.state.Jobs[i]
				m := j.CloudflareDNS
				if j.Actor != p.Actor || j.Status != "unknown" || j.Operation != cloudflareDNSUpdateOperation || m == nil || configured[j.Service] != m.ConfigDigest {
					continue
				}
				for _, credential := range out.Credentials {
					if credential.Ref == m.CredentialRef && credential.ZoneID == m.ZoneID {
						out.RecentUnresolved = append(out.RecentUnresolved, CloudflareDNSUnresolvedView{j.ID, j.Service, m.RecordName, m.RecordType, m.After, j.At})
						break
					}
				}
			}
		}
	}
	return out, nil
}

func (g *Gateway) cloudflareDNSCurrentPolicyLocked(j Job) bool {
	if j.CloudflareDNS == nil {
		return false
	}
	for _, spec := range g.state.Services {
		if spec.Name == j.Service && spec.Enabled && spec.CloudflareDNS != nil {
			return digest(spec) == j.CloudflareDNS.ConfigDigest
		}
	}
	return false
}
func (g *Gateway) ReadCurrentCloudflareDNS(ctx context.Context, p Principal, jobID string, readConsent bool) (CloudflareDNSReadCurrent, error) {
	bad := func(code string) (CloudflareDNSReadCurrent, error) { return CloudflareDNSReadCurrent{}, fail(code) }
	if ctx == nil || ctx.Err() != nil || !readConsent || !validWOLHex(jobID, 48) {
		return bad("invalid_input")
	}
	g.mu.Lock()
	if e := g.cloudflareDNSOwnerLocked(p); e != nil {
		g.mu.Unlock()
		return CloudflareDNSReadCurrent{}, e
	}
	g.pruneCloudflareDNSLocked()
	a := g.cloudflareDNS
	if g.closed || g.state.WriteBlocked || a == nil {
		g.mu.Unlock()
		return bad("cloudflare_dns_unavailable")
	}
	var metadata *CloudflareDNSIntent
	for _, j := range g.state.Jobs {
		if j.ID == jobID && j.Actor == p.Actor && j.Operation == cloudflareDNSUpdateOperation && j.Status == "unknown" && g.cloudflareDNSCurrentPolicyLocked(j) {
			metadata = copyCloudflareDNSIntent(j.CloudflareDNS)
			break
		}
	}
	if metadata == nil {
		g.mu.Unlock()
		return bad("cloudflare_dns_readback_unavailable")
	}
	if len(a.reads) >= 2 {
		g.mu.Unlock()
		return bad("capacity")
	}
	handle, inc, e := a.credentials.resolveCloudflareDNSCredential(ctx, metadata.CredentialRef, metadata.ZoneID)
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
	active := &cloudflareDNSRead{principal: p, version: g.state.Version, cancel: cancel}
	a.reads[active] = true
	a.workers.Add(1)
	started := g.now()
	g.mu.Unlock()
	defer a.workers.Done()
	defer cancel()
	record := ddnscloudflare.Record{ZoneID: metadata.ZoneID, RecordID: metadata.RecordID, Name: metadata.RecordName, Type: metadata.RecordType}
	observed, readErr := handle.Read(call, record)
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(a.reads, active)
	if call.Err() != nil || readErr != nil || g.closed || g.state.WriteBlocked || g.now().Before(started) || g.cloudflareDNSOwnerLocked(p) != nil {
		return bad("cloudflare_dns_read_failed")
	}
	_, nowInc, e := a.credentials.resolveCloudflareDNSCredential(ctx, metadata.CredentialRef, metadata.ZoneID)
	if e != nil || nowInc != inc || observed.Record != record || ddnscloudflare.ValidateContent(record, observed.Content) != nil {
		return bad("cloudflare_dns_read_failed")
	}
	valid := false
	for _, j := range g.state.Jobs {
		if j.ID == jobID && j.Actor == p.Actor && j.Status == "unknown" && j.Operation == cloudflareDNSUpdateOperation && g.cloudflareDNSCurrentPolicyLocked(j) {
			valid = true
			break
		}
	}
	if !valid {
		return bad("cloudflare_dns_readback_unavailable")
	}
	return CloudflareDNSReadCurrent{JobID: jobID, OperationStatus: "unknown", ObservedAt: g.now().UTC(), Content: observed.Content, MatchesTarget: observed.Content == metadata.After, HistoricalOutcome: "unknown"}, nil
}
