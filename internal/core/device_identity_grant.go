package core

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/identity"
	"io"
	"strings"
	"time"
)

type DeviceAuthorizationReview struct {
	ID              string    `json:"id"`
	Operation       string    `json:"operation"`
	Actor           string    `json:"actor"`
	Account         string    `json:"account"`
	DeviceID        string    `json:"deviceId"`
	RequestID       string    `json:"requestId"`
	Code            string    `json:"code"`
	Label           string    `json:"label"`
	KeyDigest       string    `json:"keyDigest"`
	Role            string    `json:"role"`
	Scoped          bool      `json:"scoped"`
	ServiceNames    []string  `json:"serviceNames"`
	GrantExpires    time.Time `json:"grantExpires"`
	Version         uint64    `json:"version"`
	IdentityVersion uint64    `json:"identityVersion"`
	PasskeyVersion  uint64    `json:"passkeyVersion"`
	DeviceVersion   uint64    `json:"deviceVersion"`
	Expires         time.Time `json:"expires"`
	Digest          string    `json:"digest"`
}
type DeviceAuthorization struct {
	ID           string    `json:"id"`
	Label        string    `json:"label"`
	KeyDigest    string    `json:"keyDigest"`
	Role         string    `json:"role"`
	Scoped       bool      `json:"scoped"`
	ServiceNames []string  `json:"serviceNames"`
	Created      time.Time `json:"created"`
	Expires      time.Time `json:"expires"`
	Active       bool      `json:"active"`
	Revoked      bool      `json:"revoked"`
	RevokedAt    time.Time `json:"revokedAt"`
}
type DeviceAuthorizationsView struct {
	Available bool                  `json:"available"`
	Version   uint64                `json:"version"`
	Devices   []DeviceAuthorization `json:"devices"`
}
type deviceApproval struct {
	review    DeviceAuthorizationReview
	principal Principal
	binding   identity.Binding
	reference string
	record    passkeyRecord
	grant     deviceAuthorizationGrant
	cancelled bool
}

func (*deviceApproval) Format(s fmt.State, _ rune) { io.WriteString(s, "[private device approval]") }
func (g *Gateway) deviceVersionLocked() uint64 {
	if g.state.DeviceAuthorizations == nil {
		return 0
	}
	return g.state.DeviceAuthorizations.Version
}
func deviceHash(v any) string {
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func copyDeviceReview(r DeviceAuthorizationReview) DeviceAuthorizationReview {
	r.ServiceNames = append([]string{}, r.ServiceNames...)
	return r
}

// Read-only own provenance remains available to a fresh primary owner while
// device login is disabled. It never enables or grants any device authority.
func (g *Gateway) deviceReaderLocked(p Principal) (identity.Account, error) {
	if e := g.authorizeLocked(p, false); e != nil {
		return identity.Account{}, e
	}
	if !supportedStateSchema(g.state.Schema) || g.state.Identity == nil || p.authority == nil || !p.authority.issued || p.Role != "owner" || p.Scoped {
		return identity.Account{}, fail("unauthorized")
	}
	return g.state.Identity.Resolve(p.Actor, p.AuthVersion)
}
func (g *Gateway) deviceOwnerLocked(p Principal) (identity.Account, error) {
	account, e := g.deviceReaderLocked(p)
	if e != nil || g.deviceIdentity == nil || g.passkeys == nil {
		return identity.Account{}, fail("unauthorized")
	}
	return account, nil
}
func (g *Gateway) deviceGrantLocked(id string) (deviceAuthorizationGrant, bool) {
	if g.state.DeviceAuthorizations != nil {
		for _, r := range g.state.DeviceAuthorizations.Records {
			if r.ID == id {
				return r, true
			}
		}
	}
	return deviceAuthorizationGrant{}, false
}
func (g *Gateway) deviceCredentialUsableLocked(r passkeyRecord) bool {
	if r.DeviceID == "" {
		return true
	}
	grant, ok := g.deviceGrantLocked(r.DeviceID)
	return ok && g.deviceGrantUsableLocked(grant, r)
}
func (g *Gateway) deviceGrantUsableLocked(grant deviceAuthorizationGrant, r passkeyRecord) bool {
	if g.closed || g.state.WriteBlocked || g.deviceIdentity == nil || g.deviceIdentity.ctx.Err() != nil || g.state.Identity == nil || grant.Revoked || !g.now().Before(grant.Expires) || r.ID != grant.PasskeyID || r.DeviceID != grant.ID || r.AccountID != grant.AccountID || r.Epoch != grant.Epoch || grant.Epoch != g.state.Identity.Epoch() || r.Origin != grant.Origin || r.RPID != grant.RPID || r.Origin != g.passkeyConfig.Origin || r.RPID != g.passkeyConfig.RPID {
		return false
	}
	account, e := g.state.Identity.Resolve(grant.AccountID, grant.AuthVersion)
	if e != nil || account.Role != grant.Role || account.Scoped != grant.Scoped || !sameDeviceNames(account.ServiceNames, grant.ServiceNames) {
		return false
	}
	digest, e := deviceIdentityKeyDigest(r)
	return e == nil && digest == grant.KeyDigest
}

// Called by every native principal/session validity path. Source absence is not
// upgraded to ordinary password authority; existing Passkey source ID must exist.
func (g *Gateway) deviceSourceLiveLocked(a *principalAuthority) bool {
	id, has := g.passkeySessions[a]
	if !has {
		return true
	}
	if g.state.Passkeys == nil {
		return false
	}
	for _, r := range g.state.Passkeys.Records {
		if r.ID == id {
			return g.deviceCredentialUsableLocked(r)
		}
	}
	return false
}
func (g *Gateway) deviceSourceExpiryLocked(a *principalAuthority) (time.Time, bool) {
	id, has := g.passkeySessions[a]
	if !has || g.state.Passkeys == nil {
		return time.Time{}, false
	}
	for _, r := range g.state.Passkeys.Records {
		if r.ID == id && r.DeviceID != "" {
			grant, ok := g.deviceGrantLocked(r.DeviceID)
			if ok {
				return grant.Expires, true
			}
		}
	}
	return time.Time{}, false
}
func (g *Gateway) pruneDevicePlansLocked() {
	if g.deviceIdentity == nil {
		return
	}
	for id, a := range g.deviceIdentity.plans {
		if a.cancelled || !g.now().Before(a.review.Expires) || g.authorizeLocked(a.principal, true) != nil || a.review.Version != g.state.Version || a.review.IdentityVersion != g.state.Identity.Version() || a.review.DeviceVersion != g.deviceVersionLocked() || a.review.PasskeyVersion != g.passkeyVersionLocked() {
			g.accountIntents.Drop(a.reference)
			delete(g.deviceIdentity.plans, id)
		}
	}
}
func (g *Gateway) PreviewDeviceAuthorization(p Principal, code string, expires time.Time) (DeviceAuthorizationReview, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	account, e := g.deviceOwnerLocked(p)
	if e != nil {
		return DeviceAuthorizationReview{}, e
	}
	g.pruneDevicePendingLocked()
	g.pruneDevicePlansLocked()
	now := g.now().UTC()
	c := g.deviceIdentity
	if len(code) != 14 || !expires.After(now) || expires.Sub(now) > 24*time.Hour || expires.Location() != time.UTC || len(c.plans) >= 32 {
		return DeviceAuthorizationReview{}, fail("device_approval_invalid")
	}
	if limit, ok := g.deviceSourceExpiryLocked(p.authority); ok && expires.After(limit) {
		return DeviceAuthorizationReview{}, fail("device_approval_invalid")
	}
	var pending *devicePending
	for _, a := range c.pending {
		if a.phase == "ready" && a.account.ID == p.Actor && a.epoch == p.IdentityEpoch && subtle.ConstantTimeCompare([]byte(code), []byte(a.code)) == 1 {
			pending = a
		}
	}
	if pending == nil {
		return DeviceAuthorizationReview{}, fail("device_request_unavailable")
	}
	grant := deviceAuthorizationGrant{ID: "dev-" + NewID()[:32], PasskeyID: pending.record.ID, AccountID: account.ID, Epoch: p.IdentityEpoch, AuthVersion: p.AuthVersion, Role: account.Role, Scoped: account.Scoped, ServiceNames: append([]string{}, account.ServiceNames...), Label: pending.label, KeyDigest: pending.keyDigest, Origin: g.passkeyConfig.Origin, RPID: g.passkeyConfig.RPID, Created: now, Expires: expires}
	record := pending.record
	record.Data = append([]byte{}, record.Data...)
	record.DeviceID = grant.ID
	review := DeviceAuthorizationReview{ID: NewID(), Operation: deviceApproveOperation, Actor: p.Actor, Account: account.Username, DeviceID: grant.ID, RequestID: pending.id, Code: pending.code, Label: grant.Label, KeyDigest: grant.KeyDigest, Role: grant.Role, Scoped: grant.Scoped, ServiceNames: append([]string{}, grant.ServiceNames...), GrantExpires: expires, Version: g.state.Version, IdentityVersion: g.state.Identity.Version(), PasskeyVersion: g.passkeyVersionLocked(), DeviceVersion: g.deviceVersionLocked(), Expires: pending.expires}
	return g.retainDeviceApprovalLocked(p, review, record, grant)
}
func (g *Gateway) PreviewDeviceRevocation(p Principal, id string) (DeviceAuthorizationReview, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	account, e := g.deviceOwnerLocked(p)
	if e != nil {
		return DeviceAuthorizationReview{}, e
	}
	g.pruneDevicePlansLocked()
	grant, ok := g.deviceGrantLocked(id)
	if !ok || grant.AccountID != p.Actor || grant.Revoked || len(g.deviceIdentity.plans) >= 32 {
		return DeviceAuthorizationReview{}, fail("device_request_unavailable")
	}
	review := DeviceAuthorizationReview{ID: NewID(), Operation: deviceRevokeOperation, Actor: p.Actor, Account: account.Username, DeviceID: id, Label: grant.Label, KeyDigest: grant.KeyDigest, Role: grant.Role, Scoped: grant.Scoped, ServiceNames: append([]string{}, grant.ServiceNames...), GrantExpires: grant.Expires, Version: g.state.Version, IdentityVersion: g.state.Identity.Version(), PasskeyVersion: g.passkeyVersionLocked(), DeviceVersion: g.deviceVersionLocked(), Expires: g.now().UTC().Add(2 * time.Minute)}
	return g.retainDeviceApprovalLocked(p, review, passkeyRecord{}, grant)
}
func (g *Gateway) retainDeviceApprovalLocked(p Principal, review DeviceAuthorizationReview, record passkeyRecord, grant deviceAuthorizationGrant) (DeviceAuthorizationReview, error) {
	if p.authority.expires.Before(review.Expires) {
		review.Expires = p.authority.expires.UTC()
	}
	if review.Operation == deviceApproveOperation {
		review.Digest = deviceGrantApprovalDigest(grant, review.ID)
	} else {
		review.Digest = deviceGrantRevocationDigest(grant, review.ID)
	}
	binding, e := identity.NewBinding(p.Actor, p.Session, p.IdentityEpoch, p.AuthVersion, review.IdentityVersion, review.Version, review.Operation, review.Digest+":"+p.authority.id)
	if e != nil {
		return DeviceAuthorizationReview{}, e
	}
	if g.accountIntents == nil {
		g.accountIntents, e = identity.NewIntents(g.now)
		if e != nil {
			return DeviceAuthorizationReview{}, e
		}
	}
	reference, e := g.accountIntents.Put(binding, []byte(review.KeyDigest))
	if e != nil {
		return DeviceAuthorizationReview{}, fail("device_capacity")
	}
	g.deviceIdentity.plans[review.ID] = &deviceApproval{review: review, principal: p, binding: binding, reference: reference, record: record, grant: grant}
	public := copyDeviceReview(review)
	public.Actor = g.pseudonym("actor", p.Actor)
	return public, nil
}
func (g *Gateway) CancelDeviceChange(p Principal, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, e := g.deviceOwnerLocked(p); e != nil {
		return e
	}
	a := g.deviceIdentity.plans[id]
	if a == nil || !sameAccountPrincipal(a.principal, p) {
		return fail("approval_binding")
	}
	a.cancelled = true
	g.accountIntents.Drop(a.reference)
	delete(g.deviceIdentity.plans, id)
	return nil
}
func (g *Gateway) ExecuteDeviceChange(p Principal, id, key string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, e := g.deviceOwnerLocked(p); e != nil {
		return Job{}, e
	}
	if !validWOLHex(id, 48) || !strings.HasPrefix(key, "k-") || !validWOLHex(strings.TrimPrefix(key, "k-"), 32) {
		return Job{}, fail("device_approval_invalid")
	}
	index := p.Actor + ":" + key
	used := g.state.Keys[index]
	for _, j := range g.state.Jobs {
		if j.ID == used || deviceOperation(j.Operation) && j.PlanID == id {
			if j.ID == used && j.Actor == p.Actor && j.PlanID == id && deviceOperation(j.Operation) {
				return g.publicPasskeyJob(j), nil
			}
			return Job{}, fail("idempotency_conflict")
		}
	}
	a := g.deviceIdentity.plans[id]
	if a == nil || a.cancelled || !sameAccountPrincipal(a.principal, p) || !g.now().Before(a.review.Expires) || a.review.Version != g.state.Version || a.review.IdentityVersion != g.state.Identity.Version() || a.review.PasskeyVersion != g.passkeyVersionLocked() || a.review.DeviceVersion != g.deviceVersionLocked() || used != "" {
		return Job{}, fail("approval_binding")
	}
	plan := a.review
	if plan.Operation == deviceApproveOperation {
		pending := g.deviceIdentity.pending[plan.RequestID]
		if pending == nil || pending.phase != "ready" || pending.keyDigest != plan.KeyDigest || pending.record.ID != a.record.ID || !g.devicePendingLiveLocked(pending) || !g.now().Before(plan.GrantExpires) {
			return Job{}, fail("approval_binding")
		}
		if limit, ok := g.deviceSourceExpiryLocked(p.authority); ok && plan.GrantExpires.After(limit) {
			return Job{}, fail("approval_binding")
		}
	}
	marker, e := g.accountIntents.Take(a.reference, a.binding)
	a.cancelled = true
	if e != nil || string(marker) != plan.KeyDigest {
		clear(marker)
		return Job{}, fail("approval_binding")
	}
	clear(marker)
	next := clone(g.state)
	if next.DeviceAuthorizations == nil {
		next.DeviceAuthorizations = &deviceAuthorizationDisk{Format: 1, Records: []deviceAuthorizationGrant{}}
	}
	next.DeviceAuthorizations.Version++
	if next.Passkeys == nil {
		next.Passkeys = &passkeyDisk{Format: 1, Records: []passkeyRecord{}}
	}
	next.Passkeys.Version++
	at := g.now().UTC()
	job := Job{Operation: plan.Operation, Service: plan.DeviceID, ID: NewID(), PlanID: id, Actor: p.Actor, Digest: plan.Digest, Status: "succeeded", Version: g.state.Version, At: at}
	if plan.Operation == deviceApproveOperation {
		candidate, e := parsePasskeyRecord(a.record)
		if e != nil {
			return Job{}, e
		}
		count := 0
		for _, r := range next.Passkeys.Records {
			if r.AccountID == p.Actor {
				count++
			}
			stored, e := parsePasskeyRecord(r)
			if e != nil {
				return Job{}, e
			}
			if string(stored.ID) == string(candidate.ID) {
				return Job{}, fail("device_approval_invalid")
			}
		}
		if count >= 8 || len(next.Passkeys.Records) >= 128 {
			return Job{}, fail("device_capacity")
		}
		record := a.record
		record.Data = append([]byte{}, record.Data...)
		next.Passkeys.Records = append(next.Passkeys.Records, record)
		grant := a.grant
		grant.PlanID = id
		grant.JobID = job.ID
		grant.Digest = job.Digest
		next.DeviceAuthorizations.Records = append(next.DeviceAuthorizations.Records, grant)
	} else {
		found := false
		for i, r := range next.DeviceAuthorizations.Records {
			if r.ID == plan.DeviceID && r.AccountID == p.Actor && !r.Revoked && r.KeyDigest == plan.KeyDigest {
				if at.Before(r.Created) {
					at = r.Created
					job.At = at
				}
				r.Revoked = true
				r.RevokedAt = at
				r.RevokeOperation = plan.Operation
				r.RevokePlanID = id
				r.RevokeJobID = job.ID
				r.RevokeDigest = job.Digest
				next.DeviceAuthorizations.Records[i] = r
				found = true
			}
		}
		if !found {
			return Job{}, fail("approval_binding")
		}
		records := []passkeyRecord{}
		for _, r := range next.Passkeys.Records {
			if r.DeviceID != plan.DeviceID {
				records = append(records, r)
			}
		}
		next.Passkeys.Records = records
	}
	next.Jobs = append(next.Jobs, job)
	next.Keys[index] = job.ID
	next.Audit = append(next.Audit, Audit{JobID: job.ID, Actor: p.Actor, Action: job.Operation, Digest: job.Digest, Status: job.Status, At: job.At})
	raiseStateFeatureSchema(&next)
	if e = validatePasskeyState(next); e != nil {
		return Job{}, e
	}
	if e = validateDeviceIdentityState(next); e != nil {
		return Job{}, e
	}
	if e = stateCapacity(next); e != nil {
		return Job{}, e
	}
	delete(g.deviceIdentity.plans, id)
	if e = g.writer.Save(next); e != nil {
		g.fence(next)
		return g.publicPasskeyJob(g.fileInitializationJobLocked(job.ID)), fail("outcome_unknown")
	}
	if _, e = g.deviceOwnerLocked(p); e != nil || !g.now().Before(plan.Expires) {
		g.fence(next)
		return g.publicPasskeyJob(g.fileInitializationJobLocked(job.ID)), fail("outcome_unknown")
	}
	g.state = next
	if plan.Operation == deviceApproveOperation {
		if pending := g.deviceIdentity.pending[plan.RequestID]; pending != nil {
			pending.phase = "approved"
			pending.code = ""
			clear(pending.record.Data)
			pending.record.Data = nil
		}
	}
	g.invalidateFileAccessLocked()
	return g.publicPasskeyJob(job), nil
}
func (g *Gateway) DeviceAuthorizationReceipt(p Principal, id string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, e := g.deviceReaderLocked(p); e != nil {
		return Job{}, e
	}
	for _, j := range g.state.Jobs {
		if j.PlanID == id && j.Actor == p.Actor && deviceOperation(j.Operation) {
			return g.publicPasskeyJob(j), nil
		}
	}
	return Job{}, fail("device_request_unavailable")
}
func (g *Gateway) ReadDeviceAuthorizations(p Principal) (DeviceAuthorizationsView, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, e := g.deviceReaderLocked(p); e != nil {
		return DeviceAuthorizationsView{}, e
	}
	v := DeviceAuthorizationsView{Available: g.deviceIdentity != nil, Version: g.deviceVersionLocked(), Devices: []DeviceAuthorization{}}
	if g.state.DeviceAuthorizations != nil {
		for _, r := range g.state.DeviceAuthorizations.Records {
			if r.AccountID != p.Actor {
				continue
			}
			active := false
			if g.state.Passkeys != nil {
				for _, pk := range g.state.Passkeys.Records {
					if pk.ID == r.PasskeyID {
						active = g.deviceGrantUsableLocked(r, pk)
					}
				}
			}
			v.Devices = append(v.Devices, DeviceAuthorization{ID: r.ID, Label: r.Label, KeyDigest: r.KeyDigest, Role: r.Role, Scoped: r.Scoped, ServiceNames: append([]string{}, r.ServiceNames...), Created: r.Created, Expires: r.Expires, Active: active, Revoked: r.Revoked, RevokedAt: r.RevokedAt})
		}
	}
	return v, nil
}

// Ordinary M17 deletion is a real revocation source and retains device provenance
// so removing an annotation cannot silently promote a device key to a primary key.
func markDevicePasskeyDeletion(next *diskState, id string, job Job) {
	if next.DeviceAuthorizations == nil {
		return
	}
	changed := false
	for i, r := range next.DeviceAuthorizations.Records {
		if r.PasskeyID == id && !r.Revoked {
			r.Revoked = true
			r.RevokedAt = job.At
			if r.RevokedAt.Before(r.Created) {
				r.RevokedAt = r.Created
			}
			r.RevokeOperation = job.Operation
			r.RevokePlanID = job.PlanID
			r.RevokeJobID = job.ID
			r.RevokeDigest = job.Digest
			next.DeviceAuthorizations.Records[i] = r
			changed = true
		}
	}
	if changed {
		next.DeviceAuthorizations.Version++
	}
}

// A reconstructible critical approval commitment detects changed grant metadata
// on restore. It is not a signature/MAC against the owner of the private DB.
func deviceGrantApprovalDigest(r deviceAuthorizationGrant, planID string) string {
	r.PlanID = planID
	r.JobID = ""
	r.Digest = ""
	r.Revoked = false
	r.RevokedAt = time.Time{}
	r.RevokeOperation = ""
	r.RevokePlanID = ""
	r.RevokeJobID = ""
	r.RevokeDigest = ""
	return deviceHash(struct {
		Operation string
		Grant     deviceAuthorizationGrant
	}{deviceApproveOperation, r})
}
func deviceGrantRevocationDigest(r deviceAuthorizationGrant, planID string) string {
	return deviceHash(struct{ Operation, PlanID, DeviceID, ApprovalDigest, KeyDigest string }{deviceRevokeOperation, planID, r.ID, r.Digest, r.KeyDigest})
}

// Only M17 deletions explicitly linked by the private device registry gain this
// private-device classification; unrelated M17 operations retain their contract.
func (g *Gateway) addDevicePrivateRevocationsLocked(out map[string]string) {
	if g.state.DeviceAuthorizations == nil {
		return
	}
	for _, r := range g.state.DeviceAuthorizations.Records {
		if r.Revoked && r.RevokeOperation == passkeyDeleteOperation {
			out[r.RevokeJobID] = r.AccountID
		}
	}
}

// DeviceAuthorizationsPage bounds the HTTP projection. Offset belongs to an
// exact registry version and the currently checked original account; it grants
// no authority and cannot be used to address another account's records.
type DeviceAuthorizationsPage struct {
	Available  bool                  `json:"available"`
	Version    uint64                `json:"version"`
	Devices    []DeviceAuthorization `json:"devices"`
	Total      int                   `json:"total"`
	NextOffset int                   `json:"nextOffset"`
}

func (g *Gateway) ReadDeviceAuthorizationsPage(p Principal, offset int, version uint64) (DeviceAuthorizationsPage, error) {
	v, e := g.ReadDeviceAuthorizations(p)
	if e != nil {
		return DeviceAuthorizationsPage{}, e
	}
	if offset < 0 || offset > len(v.Devices) || (version == 0 && offset != 0) || (version != 0 && version != v.Version) {
		return DeviceAuthorizationsPage{}, fail("device_page_conflict")
	}
	end := offset + 50
	if end > len(v.Devices) {
		end = len(v.Devices)
	}
	page := DeviceAuthorizationsPage{Available: v.Available, Version: v.Version, Total: len(v.Devices), Devices: append([]DeviceAuthorization{}, v.Devices[offset:end]...)}
	if end < len(v.Devices) {
		page.NextOffset = end
	}
	return page, nil
}
