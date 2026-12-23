package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/passkey"
	"strings"
	"time"
)

type passkeyAttempt struct {
	principal                               Principal
	account                                 identity.Account
	binding, epoch, label                   string
	identityVersion, configVersion, version uint64
	expires                                 time.Time
	enroll                                  bool
}
type PasskeyPlan struct {
	ID              string    `json:"id"`
	Operation       string    `json:"operation"`
	Actor           string    `json:"actor"`
	DeviceID        string    `json:"deviceId"`
	Label           string    `json:"label"`
	Origin          string    `json:"origin"`
	RPID            string    `json:"rpId"`
	KeyDigest       string    `json:"keyDigest"`
	Version         uint64    `json:"version"`
	IdentityVersion uint64    `json:"identityVersion"`
	PasskeyVersion  uint64    `json:"passkeyVersion"`
	Expires         time.Time `json:"expires"`
	Digest          string    `json:"digest"`
}
type passkeyApproval struct {
	plan      PasskeyPlan
	principal Principal
	binding   identity.Binding
	reference string
	cancelled bool
	record    passkeyRecord
}

// ConfigurePasskeys is native startup configuration, never HTTP/account input.
// Empty config leaves the feature disabled. No request/forwarded host is trusted.
func (g *Gateway) ConfigurePasskeys(c passkey.Config) error {
	if c.Origin == "" && c.RPID == "" {
		return nil
	}
	m, e := passkey.New(c)
	if e != nil {
		return fail("passkey_config_invalid")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.passkeys != nil {
		m.Close()
		return fail("passkey_config_invalid")
	}
	g.passkeys = m
	g.passkeyConfig = c
	g.passkeyAttempts = map[string]passkeyAttempt{}
	g.passkeyPlans = map[string]*passkeyApproval{}
	g.passkeySessions = map[*principalAuthority]string{}
	return nil
}
func (g *Gateway) passkeySelfLocked(p Principal) (identity.Account, error) {
	if e := g.authorizeLocked(p, false); e != nil {
		return identity.Account{}, e
	}
	if g.closed || g.state.WriteBlocked || g.state.Identity == nil || g.passkeys == nil || !g.liveAuthorityLocked(p) || !p.authority.issued {
		return identity.Account{}, fail("unauthorized")
	}
	return g.state.Identity.Resolve(p.Actor, p.AuthVersion)
}
func (g *Gateway) passkeyUserLocked(a identity.Account) (passkey.User, error) {
	u := passkey.User{ID: []byte(a.ID), Name: a.Username, DisplayName: a.DisplayName}
	if g.state.Passkeys != nil {
		for _, r := range g.state.Passkeys.Records {
			if g.deviceCredentialUsableLocked(r) && r.AccountID == a.ID && r.Epoch == g.state.Identity.Epoch() && r.Origin == g.passkeyConfig.Origin && r.RPID == g.passkeyConfig.RPID {
				c, e := parsePasskeyRecord(r)
				if e != nil {
					return u, e
				}
				u.Credentials = append(u.Credentials, c)
			}
		}
	}
	return u, nil
}
func (g *Gateway) prunePasskeysLocked() {
	for a := range g.passkeySessions {
		// A verified native grant can be awaiting original transport issuance.
		// Keep its source until genuinely retired/expired/stale, not merely !issued.
		stale := a.retired || !g.now().Before(a.expires) || g.sessionAuthorities[a.id] != a || g.state.Identity == nil || a.epoch != g.state.Identity.Epoch()
		if !stale {
			_, e := g.state.Identity.Resolve(a.actor, a.authVersion)
			stale = e != nil
		}
		if stale {
			delete(g.passkeySessions, a)
		}
	}
	for id, a := range g.passkeyAttempts {
		if !g.now().Before(a.expires) {
			g.passkeys.Cancel(id, a.binding)
			delete(g.passkeyAttempts, id)
		}
	}
	for id, a := range g.passkeyPlans {
		if !g.now().Before(a.plan.Expires) {
			g.accountIntents.Drop(a.reference)
			delete(g.passkeyPlans, id)
		}
	}
}
func (g *Gateway) passkeySnapshotLocked(a identity.Account, p Principal, browser string, enroll bool, label string) (passkeyAttempt, error) {
	if len(browser) < 16 || len(browser) > 512 {
		return passkeyAttempt{}, fail("unauthorized")
	}
	g.prunePasskeysLocked()
	if len(g.passkeyAttempts) >= 64 {
		return passkeyAttempt{}, fail("capacity")
	}
	attempt := passkeyAttempt{principal: p, account: a, epoch: g.state.Identity.Epoch(), identityVersion: g.state.Identity.Version(), configVersion: g.state.Version, version: g.passkeyVersionLocked(), expires: g.now().Add(2 * time.Minute), enroll: enroll, label: label}
	attempt.binding = passkeyBrowserBinding(attempt, browser)
	return attempt, nil
}
func passkeyBrowserBinding(a passkeyAttempt, browser string) string {
	authority := ""
	if a.principal.authority != nil {
		authority = a.principal.authority.id
	}
	raw, _ := json.Marshal(struct {
		Browser, Account, Epoch, Authority string
		Identity, Config, Credentials      uint64
		Enroll                             bool
	}{browser, a.account.ID, a.epoch, authority, a.identityVersion, a.configVersion, a.version, a.enroll})
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}
func (g *Gateway) passkeyAttemptLiveLocked(a passkeyAttempt) bool {
	if g.closed || g.state.WriteBlocked || g.state.Identity == nil || g.passkeys == nil || g.state.Identity.Epoch() != a.epoch || g.state.Identity.Version() != a.identityVersion || g.state.Version != a.configVersion || g.passkeyVersionLocked() != a.version || !g.now().Before(a.expires) {
		return false
	}
	_, e := g.state.Identity.Resolve(a.account.ID, a.account.AuthVersion)
	return e == nil
}
func (g *Gateway) BeginPasskeyEnrollment(ctx context.Context, p Principal, password, label, browser string) (passkey.Registration, error) {
	g.mu.Lock()
	a, e := g.passkeySelfLocked(p)
	if e != nil || !passkeyLabel(label) {
		g.mu.Unlock()
		return passkey.Registration{}, fail("unauthorized")
	}
	iv, cv, pv := g.state.Identity.Version(), g.state.Version, g.passkeyVersionLocked()
	g.mu.Unlock()
	if e = g.ReauthenticateIdentity(p, password); e != nil {
		return passkey.Registration{}, fail("reauth_failed")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	a, e = g.passkeySelfLocked(p)
	if e != nil || g.state.Identity.Version() != iv || g.state.Version != cv || g.passkeyVersionLocked() != pv {
		return passkey.Registration{}, fail("approval_binding")
	}
	count := 0
	if g.state.Passkeys != nil {
		for _, r := range g.state.Passkeys.Records {
			if r.AccountID == p.Actor {
				count++
			}
		}
		if len(g.state.Passkeys.Records) >= 128 {
			return passkey.Registration{}, fail("capacity")
		}
	}
	if count >= 8 {
		return passkey.Registration{}, fail("capacity")
	}
	attempt, e := g.passkeySnapshotLocked(a, p, browser, true, label)
	if e != nil {
		return passkey.Registration{}, e
	}
	u, e := g.passkeyUserLocked(a)
	if e != nil {
		return passkey.Registration{}, e
	}
	r, e := g.passkeys.BeginRegistration(ctx, u, attempt.binding)
	if e != nil {
		return r, fail("passkey_unavailable")
	}
	g.passkeyAttempts[r.ID] = attempt
	return r, nil
}
func (g *Gateway) takePasskeyAttemptLocked(id, browser string, enroll bool, p Principal) (passkeyAttempt, error) {
	a, ok := g.passkeyAttempts[id]
	delete(g.passkeyAttempts, id)
	if !ok {
		return a, fail("unauthorized")
	}
	if passkeyBrowserBinding(a, browser) != a.binding || a.enroll != enroll || !g.passkeyAttemptLiveLocked(a) || enroll && !sameAccountPrincipal(p, a.principal) {
		g.passkeys.Cancel(id, a.binding)
		return a, fail("unauthorized")
	}
	if enroll {
		if _, e := g.passkeySelfLocked(p); e != nil {
			g.passkeys.Cancel(id, a.binding)
			return a, e
		}
	}
	return a, nil
}
func (g *Gateway) PreviewPasskeyEnrollment(ctx context.Context, p Principal, id, browser string, raw []byte) (PasskeyPlan, error) {
	g.mu.Lock()
	a, e := g.takePasskeyAttemptLocked(id, browser, true, p)
	if e != nil {
		g.mu.Unlock()
		return PasskeyPlan{}, e
	}
	g.passkeyWorkers.Add(1)
	g.mu.Unlock()
	defer g.passkeyWorkers.Done()
	credential, e := g.passkeys.FinishRegistration(ctx, id, a.binding, raw)
	if e != nil {
		return PasskeyPlan{}, fail("passkey_proof_invalid")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.passkeyAttemptLiveLocked(a) {
		return PasskeyPlan{}, fail("approval_binding")
	}
	if _, e = g.passkeySelfLocked(p); e != nil {
		return PasskeyPlan{}, e
	}
	data, e := json.Marshal(credential)
	if e != nil {
		return PasskeyPlan{}, fail("passkey_proof_invalid")
	}
	record := passkeyRecord{ID: NewID(), AccountID: p.Actor, Epoch: a.epoch, Origin: g.passkeyConfig.Origin, RPID: g.passkeyConfig.RPID, Label: a.label, Data: data, Created: g.now().UTC()}
	if _, e = parsePasskeyRecord(record); e != nil {
		return PasskeyPlan{}, e
	}
	return g.retainPasskeyPlanLocked(p, record, passkeyEnrollOperation, a.expires)
}
func (g *Gateway) retainPasskeyPlanLocked(p Principal, r passkeyRecord, operation string, expires time.Time) (PasskeyPlan, error) {
	g.prunePasskeysLocked()
	if len(g.passkeyPlans) >= 64 {
		return PasskeyPlan{}, fail("capacity")
	}
	plan := PasskeyPlan{ID: NewID(), Operation: operation, Actor: p.Actor, DeviceID: r.ID, Label: r.Label, Origin: r.Origin, RPID: r.RPID, KeyDigest: passkeyCredentialDigest(r), Version: g.state.Version, IdentityVersion: g.state.Identity.Version(), PasskeyVersion: g.passkeyVersionLocked(), Expires: expires}
	if p.authority.expires.Before(plan.Expires) {
		plan.Expires = p.authority.expires
	}
	raw, _ := json.Marshal(plan)
	h := sha256.Sum256(raw)
	plan.Digest = hex.EncodeToString(h[:])
	binding, e := identity.NewBinding(p.Actor, p.Session, p.IdentityEpoch, p.AuthVersion, plan.IdentityVersion, plan.Version, operation, plan.Digest+":"+p.authority.id)
	if e != nil {
		return PasskeyPlan{}, e
	}
	if g.accountIntents == nil {
		g.accountIntents, e = identity.NewIntents(g.now)
		if e != nil {
			return PasskeyPlan{}, e
		}
	}
	// The credential contains public registration metadata, not a secret.
	// Seal a fixed-size marker bound to its exact digest, preserving the
	// original intent store's 2KiB secret limit and immutable private candidate.
	secret := []byte(plan.KeyDigest)
	ref, e := g.accountIntents.Put(binding, secret)
	if e != nil {
		return PasskeyPlan{}, e
	}
	g.passkeyPlans[plan.ID] = &passkeyApproval{plan: plan, principal: p, binding: binding, reference: ref, record: r}
	return g.publicPasskeyPlan(plan), nil
}
func (g *Gateway) PreviewPasskeyDeletion(p Principal, id, password string) (PasskeyPlan, error) {
	g.mu.Lock()
	_, e := g.passkeySelfLocked(p)
	if e != nil {
		g.mu.Unlock()
		return PasskeyPlan{}, e
	}
	iv, cv, pv := g.state.Identity.Version(), g.state.Version, g.passkeyVersionLocked()
	g.mu.Unlock()
	if e = g.ReauthenticateIdentity(p, password); e != nil {
		return PasskeyPlan{}, fail("reauth_failed")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, e = g.passkeySelfLocked(p); e != nil || g.state.Identity.Version() != iv || g.state.Version != cv || g.passkeyVersionLocked() != pv {
		return PasskeyPlan{}, fail("approval_binding")
	}
	if g.state.Passkeys != nil {
		for _, r := range g.state.Passkeys.Records {
			if r.ID == id && r.AccountID == p.Actor {
				return g.retainPasskeyPlanLocked(p, r, passkeyDeleteOperation, g.now().Add(2*time.Minute))
			}
		}
	}
	return PasskeyPlan{}, fail("passkey_missing")
}
func (g *Gateway) CancelPasskeyChange(p Principal, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, e := g.passkeySelfLocked(p); e != nil {
		return e
	}
	a := g.passkeyPlans[id]
	if a == nil {
		return fail("plan_missing")
	}
	if !sameAccountPrincipal(p, a.principal) {
		return fail("approval_binding")
	}
	a.cancelled = true
	g.accountIntents.Drop(a.reference)
	return nil
}
func (g *Gateway) ExecutePasskeyChange(p Principal, id, key string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, e := g.passkeySelfLocked(p); e != nil {
		return Job{}, e
	}
	if len(key) < 3 || len(key) > 128 {
		return Job{}, fail("invalid_key")
	}
	if jid, ok := g.state.Keys[p.Actor+":"+key]; ok {
		for _, j := range g.state.Jobs {
			if j.ID == jid && j.Actor == p.Actor && j.PlanID == id && (j.Operation == passkeyEnrollOperation || j.Operation == passkeyDeleteOperation) {
				return g.publicPasskeyJob(j), nil
			}
		}
		return Job{}, fail("idempotency_conflict")
	}
	for _, j := range g.state.Jobs {
		if j.PlanID == id {
			return Job{}, fail("approval_consumed")
		}
	}
	a := g.passkeyPlans[id]
	if a == nil {
		return Job{}, fail("plan_missing")
	}
	plan := a.plan
	if a.cancelled || !sameAccountPrincipal(p, a.principal) || !g.now().Before(plan.Expires) || plan.Version != g.state.Version || plan.IdentityVersion != g.state.Identity.Version() || plan.PasskeyVersion != g.passkeyVersionLocked() {
		return Job{}, fail("approval_binding")
	}
	if len(g.state.Jobs) >= 10000 || len(g.state.Audit) >= 20000 {
		return Job{}, fail("capacity")
	}
	proof, e := g.accountIntents.Take(a.reference, a.binding)
	a.cancelled = true
	if e != nil {
		return Job{}, fail("approval_expired")
	}
	defer clear(proof)
	next := clone(g.state)
	if next.Passkeys == nil {
		next.Passkeys = &passkeyDisk{Format: 1, Records: []passkeyRecord{}}
	}
	next.Passkeys.Version++
	if plan.Operation == passkeyEnrollOperation {
		if string(proof) != plan.KeyDigest || passkeyCredentialDigest(a.record) != plan.KeyDigest {
			return Job{}, fail("approval_binding")
		}
		r := a.record
		r.Data = append([]byte{}, a.record.Data...)
		next.Passkeys.Records = append(next.Passkeys.Records, r)
	} else {
		if string(proof) != plan.KeyDigest {
			return Job{}, fail("approval_binding")
		}
		found := false
		records := []passkeyRecord{}
		for _, r := range next.Passkeys.Records {
			if r.ID == plan.DeviceID && r.AccountID == p.Actor && passkeyCredentialDigest(r) == plan.KeyDigest {
				found = true
				continue
			}
			records = append(records, r)
		}
		if !found {
			return Job{}, fail("passkey_missing")
		}
		next.Passkeys.Records = records
	}
	raiseStateFeatureSchema(&next)
	if e = validatePasskeyState(next); e != nil {
		return Job{}, e
	}
	job := Job{ID: NewID(), PlanID: id, Operation: plan.Operation, Actor: p.Actor, Key: key, Digest: plan.Digest, Status: "succeeded", Version: g.state.Version, At: g.now().UTC()}
	next.Jobs = append(next.Jobs, job)
	next.Keys[p.Actor+":"+key] = job.ID
	if plan.Operation == passkeyDeleteOperation {
		markDevicePasskeyDeletion(&next, plan.DeviceID, job)
	}
	next.Audit = append(next.Audit, Audit{JobID: job.ID, Actor: p.Actor, Action: job.Operation, Digest: job.Digest, Status: job.Status, At: job.At})
	if e = stateCapacity(next); e != nil {
		return Job{}, e
	}
	if e = g.writer.Save(next); e != nil {
		g.fence(next)
		return Job{}, fail("outcome_unknown")
	}
	if _, e = g.passkeySelfLocked(p); e != nil || !g.now().Before(plan.Expires) {
		g.fence(next)
		return Job{}, fail("outcome_unknown")
	}
	g.state = next
	if plan.Operation == passkeyDeleteOperation {
		for authority, source := range g.passkeySessions {
			if source == plan.DeviceID {
				authority.retired = true
				delete(g.passkeySessions, authority)
			}
		}
		g.invalidateFileAccessLocked()
	}
	return g.publicPasskeyJob(job), nil
}
func (g *Gateway) ReadPasskeys(p Principal) (PasskeyView, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, e := g.passkeySelfLocked(p); e != nil {
		return PasskeyView{}, e
	}
	v := PasskeyView{Available: true, Version: g.passkeyVersionLocked(), IdentityVersion: g.state.Identity.Version(), Origin: g.passkeyConfig.Origin, RPID: g.passkeyConfig.RPID, Devices: []PasskeyDevice{}}
	if g.state.Passkeys != nil {
		for _, r := range g.state.Passkeys.Records {
			if r.AccountID != p.Actor {
				continue
			}
			c, e := parsePasskeyRecord(r)
			if e != nil {
				return v, e
			}
			v.Devices = append(v.Devices, PasskeyDevice{ID: r.ID, Label: r.Label, Origin: r.Origin, RPID: r.RPID, Active: g.deviceCredentialUsableLocked(r) && r.Epoch == g.state.Identity.Epoch() && r.Origin == v.Origin && r.RPID == v.RPID, BackupEligible: c.Flags.BackupEligible, BackupState: c.Flags.BackupState, Created: r.Created, LastUsed: r.LastUsed})
		}
	}
	return v, nil
}
func (g *Gateway) BeginPasskeyLogin(ctx context.Context, username, browser string) (passkey.Assertion, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.state.WriteBlocked || g.state.Identity == nil || g.passkeys == nil {
		return passkey.Assertion{}, fail("unauthorized")
	}
	var account identity.Account
	for _, a := range g.state.Identity.Accounts() {
		if a.Username == username && !a.Disabled && !a.Deleted {
			account = a
			break
		}
	}
	if account.ID == "" {
		return passkey.Assertion{}, fail("unauthorized")
	}
	g.prunePasskeysLocked()
	attempt, e := g.passkeySnapshotLocked(account, Principal{}, browser, false, "")
	if e != nil {
		return passkey.Assertion{}, e
	}
	u, e := g.passkeyUserLocked(account)
	if e != nil {
		return passkey.Assertion{}, e
	}
	r, e := g.passkeys.BeginLogin(ctx, u, attempt.binding)
	if e != nil {
		return r, fail("unauthorized")
	}
	g.passkeyAttempts[r.ID] = attempt
	return r, nil
}
func (g *Gateway) FinishPasskeyLogin(ctx context.Context, id, browser string, raw []byte, sessionID string) (Principal, error) {
	if len(sessionID) > 256 || strings.TrimSpace(sessionID) == "" {
		return Principal{}, fail("unauthorized")
	}
	g.mu.Lock()
	a, e := g.takePasskeyAttemptLocked(id, browser, false, Principal{})
	if e != nil {
		g.mu.Unlock()
		return Principal{}, e
	}
	g.passkeyWorkers.Add(1)
	g.mu.Unlock()
	defer g.passkeyWorkers.Done()
	credential, e := g.passkeys.FinishLogin(ctx, id, a.binding, raw)
	if e != nil {
		return Principal{}, fail("unauthorized")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.passkeyAttemptLiveLocked(a) {
		return Principal{}, fail("unauthorized")
	}
	current, e := g.state.Identity.Resolve(a.account.ID, a.account.AuthVersion)
	if e != nil {
		return Principal{}, fail("unauthorized")
	}
	next := clone(g.state)
	recordID := ""
	for i, r := range next.Passkeys.Records {
		stored, e := parsePasskeyRecord(r)
		if e != nil {
			return Principal{}, e
		}
		if g.deviceCredentialUsableLocked(r) && r.AccountID == current.ID && r.Epoch == a.epoch && r.Origin == g.passkeyConfig.Origin && r.RPID == g.passkeyConfig.RPID && string(stored.ID) == string(credential.ID) {
			data, e := json.Marshal(credential)
			if e != nil {
				return Principal{}, fail("unauthorized")
			}
			next.Passkeys.Records[i].Data = data
			next.Passkeys.Records[i].LastUsed = g.now().UTC()
			recordID = r.ID
			break
		}
	}
	if recordID == "" {
		return Principal{}, fail("unauthorized")
	}
	next.Passkeys.Version++
	if e = validatePasskeyState(next); e != nil {
		return Principal{}, e
	}
	if e = stateCapacity(next); e != nil {
		return Principal{}, e
	}
	if e = g.writer.Save(next); e != nil {
		g.fence(next)
		return Principal{}, fail("outcome_unknown")
	}
	if !g.passkeyAttemptLiveLocked(a) || ctx.Err() != nil {
		g.fence(next)
		return Principal{}, fail("outcome_unknown")
	}
	g.state = next
	p := Principal{Actor: current.ID, Session: sessionID, Role: current.Role, Scoped: current.Scoped, AuthVersion: current.AuthVersion, IdentityEpoch: a.epoch, ServiceNames: map[string]bool{}}
	for _, name := range current.ServiceNames {
		p.ServiceNames[name] = true
	}
	if e = g.mintAuthorityLocked(&p); e != nil {
		return Principal{}, e
	}
	g.passkeySessions[p.authority] = recordID
	if limit, ok := g.deviceSourceExpiryLocked(p.authority); ok && limit.Before(p.authority.expires) {
		p.authority.expires, p.authority.ceiling = limit, limit
	}
	return p, nil
}

// PasskeyOrigin is fixed operator metadata, not request-derived authority.
func (g *Gateway) PasskeyOrigin() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.passkeys == nil {
		return ""
	}
	return g.passkeyConfig.Origin
}
func (g *Gateway) PasskeyReceipt(p Principal, id string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, e := g.passkeySelfLocked(p); e != nil {
		return Job{}, e
	}
	for _, j := range g.state.Jobs {
		if j.ID == id && j.Actor == p.Actor && (j.Operation == passkeyEnrollOperation || j.Operation == passkeyDeleteOperation) {
			return g.publicPasskeyJob(j), nil
		}
	}
	return Job{}, fail("passkey_missing")
}
func (g *Gateway) CancelPasskeyAttempt(id, browser string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	a, ok := g.passkeyAttempts[id]
	if !ok || g.passkeys == nil || passkeyBrowserBinding(a, browser) != a.binding {
		return
	}
	delete(g.passkeyAttempts, id)
	g.passkeys.Cancel(id, a.binding)
}

// Display projections never mutate the private approval/digest or account ID.
func (g *Gateway) publicPasskeyPlan(p PasskeyPlan) PasskeyPlan {
	p.Actor = g.pseudonym("actor", p.Actor)
	return p
}
func (g *Gateway) publicPasskeyJob(j Job) Job {
	j = cloneJob(j)
	j.Actor = g.pseudonym("actor", j.Actor)
	j.Key = ""
	return j
}
