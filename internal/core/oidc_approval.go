package core

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/identity"
	"maps"
	"strings"
	"time"
)

type OIDCPlan struct {
	ID              string              `json:"id"`
	Actor           string              `json:"actor"`
	Operation       string              `json:"operation"`
	Version         uint64              `json:"version"`
	IdentityVersion uint64              `json:"identityVersion"`
	OIDCVersion     uint64              `json:"oidcVersion"`
	ProviderBefore  *OIDCProviderRecord `json:"providerBefore,omitempty"`
	ProviderAfter   *OIDCProviderRecord `json:"providerAfter,omitempty"`
	MappingBefore   *OIDCMapping        `json:"mappingBefore,omitempty"`
	MappingAfter    *OIDCMapping        `json:"mappingAfter,omitempty"`
	Expires         time.Time           `json:"expires"`
	Digest          string              `json:"digest"`
}
type oidcApproval struct {
	plan      OIDCPlan
	principal Principal
	epoch     string
	binding   identity.Binding
	reference string
	spent     bool
}

func copyOIDCPlan(p OIDCPlan) OIDCPlan {
	if p.ProviderBefore != nil {
		v := cloneOIDCProvider(*p.ProviderBefore)
		p.ProviderBefore = &v
	}
	if p.ProviderAfter != nil {
		v := cloneOIDCProvider(*p.ProviderAfter)
		p.ProviderAfter = &v
	}
	if p.MappingBefore != nil {
		v := *p.MappingBefore
		p.MappingBefore = &v
	}
	if p.MappingAfter != nil {
		v := *p.MappingAfter
		p.MappingAfter = &v
	}
	return p
}
func (g *Gateway) oidcProviderCandidateLocked(d OIDCProviderDraft) (OIDCPlan, error) {
	after := OIDCProviderRecord{Config: d.Config, Pins: d.Pins, Enabled: d.Enabled, Revision: g.oidcVersionLocked() + 1}
	if after.Config.ClientAuth == "" {
		after.Config.ClientAuth = "none"
	}
	after = cloneOIDCProvider(after)
	if !oidcProviderValid(after) {
		return OIDCPlan{}, fail("oidc_invalid")
	}
	if after.Enabled && !g.oidcProviderCredentialReadyLocked(after.Config) {
		return OIDCPlan{}, fail("oidc_credential_unavailable")
	}
	plan := OIDCPlan{Operation: oidcProviderOperation, ProviderAfter: &after}
	old, exists := g.oidcProviderLocked(after.Config.ProviderID)
	if exists {
		if old.Config.Issuer != after.Config.Issuer {
			return OIDCPlan{}, fail("oidc_issuer_immutable")
		}
		plan.ProviderBefore = &old
		left, right := old, after
		left.Revision = 0
		right.Revision = 0
		a, _ := json.Marshal(left)
		b, _ := json.Marshal(right)
		if string(a) == string(b) {
			return OIDCPlan{}, fail("oidc_unchanged")
		}
	} else if g.state.OIDC != nil && len(g.state.OIDC.Providers) >= 16 {
		return OIDCPlan{}, fail("capacity")
	}
	return plan, nil
}
func (g *Gateway) oidcMappingCandidateLocked(d OIDCMappingDraft) (OIDCPlan, error) {
	provider, exists := g.oidcProviderLocked(d.ProviderID)
	if !exists || !oidcSubjectValid(d.Subject) {
		return OIDCPlan{}, fail("oidc_invalid")
	}
	var before *OIDCMapping
	if state := g.state.OIDC; state != nil {
		for _, m := range state.Mappings {
			if m.ProviderID == d.ProviderID && m.Subject == d.Subject {
				value := m
				before = &value
				break
			}
		}
	}
	if d.Revoke {
		if before == nil || !before.Enabled || (d.AccountID != "" && d.AccountID != before.AccountID) {
			return OIDCPlan{}, fail("oidc_invalid")
		}
		after := *before
		after.Enabled = false
		after.Revision = g.oidcVersionLocked() + 1
		return OIDCPlan{Operation: oidcMappingOperation, MappingBefore: before, MappingAfter: &after}, nil
	}
	found := false
	for _, a := range g.state.Identity.Accounts() {
		if a.ID == d.AccountID && !a.Disabled && !a.Deleted {
			found = true
			break
		}
	}
	if !found {
		return OIDCPlan{}, fail("account_missing")
	}
	if before != nil && before.AccountID == d.AccountID && before.Enabled {
		return OIDCPlan{}, fail("oidc_unchanged")
	}
	if before == nil && len(g.state.OIDC.Mappings) >= 256 {
		return OIDCPlan{}, fail("capacity")
	}
	after := OIDCMapping{ID: NewID(), ProviderID: d.ProviderID, Issuer: provider.Config.Issuer, Subject: d.Subject, AccountID: d.AccountID, Enabled: true, Revision: g.oidcVersionLocked() + 1}
	if before != nil {
		after.ID = before.ID
	}
	return OIDCPlan{Operation: oidcMappingOperation, MappingBefore: before, MappingAfter: &after}, nil
}
func (g *Gateway) PreviewOIDCProvider(p Principal, draft OIDCProviderDraft, password string) (OIDCPlan, error) {
	draftRecord := cloneOIDCProvider(OIDCProviderRecord{Config: draft.Config, Pins: draft.Pins, Enabled: draft.Enabled})
	draft = OIDCProviderDraft{Config: draftRecord.Config, Pins: draftRecord.Pins, Enabled: draftRecord.Enabled}
	return g.previewOIDC(p, password, func() (OIDCPlan, error) { return g.oidcProviderCandidateLocked(draft) })
}
func (g *Gateway) PreviewOIDCMapping(p Principal, draft OIDCMappingDraft, password string) (OIDCPlan, error) {
	return g.previewOIDC(p, password, func() (OIDCPlan, error) { return g.oidcMappingCandidateLocked(draft) })
}
func (g *Gateway) previewOIDC(p Principal, password string, candidate func() (OIDCPlan, error)) (OIDCPlan, error) {
	g.mu.Lock()
	if e := g.oidcOwnerLocked(p); e != nil {
		g.mu.Unlock()
		return OIDCPlan{}, e
	}
	if _, e := candidate(); e != nil {
		g.mu.Unlock()
		return OIDCPlan{}, e
	}
	version, book, epoch, config := g.oidcVersionLocked(), g.state.Identity.Version(), g.state.Identity.Epoch(), g.state.Version
	g.mu.Unlock()
	if e := g.ReauthenticateIdentity(p, password); e != nil {
		return OIDCPlan{}, fail("reauth_failed")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.oidcOwnerLocked(p); e != nil {
		return OIDCPlan{}, e
	}
	if g.state.Identity.Version() != book || g.state.Identity.Epoch() != epoch {
		return OIDCPlan{}, fail("identity_conflict")
	}
	if g.state.Version != config {
		return OIDCPlan{}, fail("config_conflict")
	}
	if g.oidcVersionLocked() != version || version >= configurationMaxVersion {
		return OIDCPlan{}, fail("oidc_conflict")
	}
	plan, e := candidate()
	if e != nil {
		return OIDCPlan{}, e
	}
	now := g.now()
	if g.oidcPlans == nil {
		g.oidcPlans = map[string]*oidcApproval{}
	}
	for id, a := range g.oidcPlans {
		if !now.Before(a.plan.Expires) {
			if g.accountIntents != nil {
				g.accountIntents.Drop(a.reference)
			}
			delete(g.oidcPlans, id)
		}
	}
	if len(g.oidcPlans) >= 64 || len(g.state.Jobs) >= 10000 || len(g.state.Audit) >= 20000 {
		return OIDCPlan{}, fail("capacity")
	}
	plan.ID = NewID()
	plan.Actor = p.Actor
	plan.Version = config
	plan.IdentityVersion = book
	plan.OIDCVersion = version
	plan.Expires = now.Add(3 * time.Minute)
	if p.authority.expires.Before(plan.Expires) {
		plan.Expires = p.authority.expires
	}
	capacityPlan := plan
	capacityPlan.Digest = strings.Repeat("f", 64)
	next, _ := g.oidcNextStateLocked(p, capacityPlan, strings.Repeat("\x00", 128))
	if e = stateCapacity(next); e != nil {
		return OIDCPlan{}, e
	}
	raw, _ := json.Marshal(struct {
		Plan      OIDCPlan
		Authority string
	}{plan, p.authority.id})
	metadata := sha256.Sum256(raw)
	binding, e := identity.NewBinding(p.Actor, p.Session, epoch, p.AuthVersion, book, config, plan.Operation, hex.EncodeToString(metadata[:]))
	if e != nil {
		return OIDCPlan{}, fail("oidc_invalid")
	}
	if g.accountIntents == nil {
		g.accountIntents, e = identity.NewIntents(g.now)
		if e != nil {
			return OIDCPlan{}, e
		}
	}
	reference, e := g.accountIntents.Put(binding, []byte{1})
	if e != nil {
		return OIDCPlan{}, e
	}
	mac := hmac.New(sha256.New, g.auditKey[:])
	mac.Write(raw)
	mac.Write([]byte(reference))
	plan.Digest = hex.EncodeToString(mac.Sum(nil))
	stored := p
	stored.ServiceNames = maps.Clone(p.ServiceNames)
	g.oidcPlans[plan.ID] = &oidcApproval{plan: copyOIDCPlan(plan), principal: stored, epoch: epoch, binding: binding, reference: reference}
	return copyOIDCPlan(plan), nil
}
func (g *Gateway) oidcNextStateLocked(p Principal, plan OIDCPlan, key string) (diskState, Job) {
	next := clone(g.state)
	if next.OIDC == nil {
		next.OIDC = &oidcDisk{Format: 1, Epoch: next.Identity.Epoch(), OIDCConfiguration: OIDCConfiguration{Providers: []OIDCProviderRecord{}, Mappings: []OIDCMapping{}}}
	}
	next.OIDC.Version = plan.OIDCVersion + 1
	if after := plan.ProviderAfter; after != nil {
		found := false
		for i, old := range next.OIDC.Providers {
			if old.Config.ProviderID == after.Config.ProviderID {
				next.OIDC.Providers[i] = cloneOIDCProvider(*after)
				found = true
				break
			}
		}
		if !found {
			next.OIDC.Providers = append(next.OIDC.Providers, cloneOIDCProvider(*after))
		}
	}
	if after := plan.MappingAfter; after != nil {
		found := false
		for i, old := range next.OIDC.Mappings {
			if old.ID == after.ID {
				next.OIDC.Mappings[i] = *after
				found = true
				break
			}
		}
		if !found {
			next.OIDC.Mappings = append(next.OIDC.Mappings, *after)
		}
	}
	if next.Schema < oidcFeatureSchema {
		next.Schema = oidcFeatureSchema
	}
	job := Job{ID: NewID(), PlanID: plan.ID, Actor: p.Actor, Operation: plan.Operation, Key: key, Digest: plan.Digest, Status: "succeeded", Version: next.Version, At: g.now()}
	next.Jobs = append(next.Jobs, job)
	next.Keys[p.Actor+":"+key] = job.ID
	next.Audit = append(next.Audit, Audit{JobID: job.ID, Actor: p.Actor, Action: plan.Operation, Digest: plan.Digest, Status: "succeeded", At: job.At})
	return next, job
}
func (g *Gateway) CancelOIDCChange(p Principal, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.oidcOwnerLocked(p); e != nil {
		return e
	}
	a := g.oidcPlans[id]
	if a == nil {
		return fail("plan_missing")
	}
	if !sameAccountPrincipal(p, a.principal) {
		return fail("approval_binding")
	}
	a.spent = true
	g.accountIntents.Drop(a.reference)
	return nil
}
func (g *Gateway) ExecuteOIDCChange(p Principal, id, key string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.oidcOwnerLocked(p); e != nil {
		return Job{}, e
	}
	if len(key) < 3 || len(key) > 128 {
		return Job{}, fail("invalid_key")
	}
	if priorID, exists := g.state.Keys[p.Actor+":"+key]; exists {
		for _, j := range g.state.Jobs {
			if j.ID == priorID && j.Actor == p.Actor && j.PlanID == id && oidcOperation(j.Operation) {
				return cloneJob(j), nil
			}
		}
		return Job{}, fail("idempotency_conflict")
	}
	for _, j := range g.state.Jobs {
		if j.PlanID == id && oidcOperation(j.Operation) {
			return Job{}, fail("approval_consumed")
		}
	}
	a := g.oidcPlans[id]
	if a == nil {
		return Job{}, fail("plan_missing")
	}
	if !sameAccountPrincipal(p, a.principal) {
		return Job{}, fail("approval_binding")
	}
	if a.spent {
		return Job{}, fail("cancelled")
	}
	plan := a.plan
	if !g.now().Before(plan.Expires) {
		g.accountIntents.Drop(a.reference)
		return Job{}, fail("approval_expired")
	}
	if g.state.Identity.Version() != plan.IdentityVersion || g.state.Identity.Epoch() != a.epoch {
		return Job{}, fail("identity_conflict")
	}
	if g.state.Version != plan.Version {
		return Job{}, fail("config_conflict")
	}
	if g.oidcVersionLocked() != plan.OIDCVersion {
		return Job{}, fail("oidc_conflict")
	}
	if after := plan.ProviderAfter; after != nil && after.Enabled && !g.oidcProviderCredentialReadyLocked(after.Config) {
		return Job{}, fail("oidc_credential_unavailable")
	}
	if len(g.state.Jobs) >= 10000 || len(g.state.Audit) >= 20000 {
		return Job{}, fail("capacity")
	}
	next, job := g.oidcNextStateLocked(p, plan, key)
	if e := validateOIDCState(next); e != nil {
		return Job{}, e
	}
	if e := stateCapacity(next); e != nil {
		return Job{}, e
	}
	proof, e := g.accountIntents.Take(a.reference, a.binding)
	if e != nil {
		return Job{}, fail("approval_expired")
	}
	valid := len(proof) == 1 && proof[0] == 1
	clear(proof)
	a.spent = true
	if !valid {
		return Job{}, fail("approval_binding")
	}
	if e = g.writer.Save(next); e != nil {
		g.fence(next)
		g.closeOIDCLocked()
		return Job{}, fail("outcome_unknown")
	}
	g.state = next
	g.cancelOIDCAttemptsLocked()
	if plan.ProviderAfter != nil {
		provider := plan.ProviderAfter.Config.ProviderID
		if runtime := g.oidcClients[provider]; runtime != nil {
			runtime.client.Close()
			delete(g.oidcClients, provider)
		}
		g.retireOIDCSessionsLocked(provider, "")
	}
	if plan.MappingAfter != nil {
		g.retireOIDCSessionsLocked("", plan.MappingAfter.ID)
	}
	g.invalidateFileAccessLocked()
	return cloneJob(job), nil
}
