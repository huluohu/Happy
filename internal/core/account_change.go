package core

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/identity"
	"io"
	"maps"
	"strings"
	"time"
)

const profileOperation = "identity.profile"
const accessOperation = "identity.access"
const scopeOperation = "identity.scope"
const createAccountOperation = "identity.create"
const passwordAccountOperation = "identity.password"

func adminAccountOperation(op string) bool {
	return op == selectedAdminSessionsOperation || op == adminSessionsOperation || op == scopeOperation || op == accessOperation || op == createAccountOperation || op == passwordAccountOperation
}

type AccountDraft struct {
	Operation    string   `json:"operation"`
	Username     string   `json:"username,omitempty"`
	Scoped       bool     `json:"scoped,omitempty"`
	ServiceNames []string `json:"serviceNames,omitempty"`
	DisplayName  string   `json:"displayName,omitempty"`
	TargetID     string   `json:"targetId,omitempty"`
	Role         string   `json:"role,omitempty"`
	Disabled     bool     `json:"disabled,omitempty"`
}

// AccountPlan contains authorized review metadata only. Secret material,
// reauthentication proof, session tokens and verifiers are never DTO fields.
type AccountPlan struct {
	SessionSelection *SessionSelection `json:"sessionSelection,omitempty"`
	PasswordPolicy   string            `json:"passwordPolicy,omitempty"`
	ID               string            `json:"id"`
	Actor            string            `json:"actor"`
	Operation        string            `json:"operation"`
	Version          uint64            `json:"version"`
	IdentityVersion  uint64            `json:"identityVersion"`
	Before           identity.Account  `json:"before"`
	After            identity.Account  `json:"after"`
	Expires          time.Time         `json:"expires"`
	Digest           string            `json:"digest"`
}
type accountApproval struct {
	selection *sessionCapture
	plan      AccountPlan
	principal Principal
	binding   identity.Binding
	reference string
	cancelled bool
}

func (*accountApproval) Format(s fmt.State, _ rune) { io.WriteString(s, "[private account approval]") }
func cloneAccountPlan(plan AccountPlan) AccountPlan {
	plan.SessionSelection = cloneSessionSelection(plan.SessionSelection)
	plan.Before.ServiceNames = append([]string{}, plan.Before.ServiceNames...)
	plan.After.ServiceNames = append([]string{}, plan.After.ServiceNames...)
	return plan
}
func sameAccountPrincipal(a, b Principal) bool {
	return a.authority == b.authority && a.Actor == b.Actor && a.Session == b.Session && a.Role == b.Role && a.IdentityEpoch == b.IdentityEpoch && a.AuthVersion == b.AuthVersion && a.Scoped == b.Scoped && maps.Equal(a.ServiceNames, b.ServiceNames)
}
func (g *Gateway) profileCandidateLocked(p Principal, draft AccountDraft) (identity.Book, identity.Account, identity.Account, error) {
	if e := g.authorizeLocked(p, false); e != nil {
		return identity.Book{}, identity.Account{}, identity.Account{}, e
	}
	if g.closed {
		return identity.Book{}, identity.Account{}, identity.Account{}, fail("closed")
	}
	if g.state.WriteBlocked {
		return identity.Book{}, identity.Account{}, identity.Account{}, fail("recovery_required")
	}
	if g.state.Identity == nil {
		return identity.Book{}, identity.Account{}, identity.Account{}, fail("profile_unavailable")
	}
	if draft.Operation == "sessions" {
		return g.sessionsCandidateLocked(p, draft)
	}
	if draft.Operation == "access" || draft.Operation == "scope" {
		return g.accessCandidateLocked(p, draft)
	}
	if draft.Username != "" || draft.Scoped || len(draft.ServiceNames) > 0 || draft.TargetID != "" || draft.Role != "" || draft.Disabled || draft.Operation != "profile" {
		return identity.Book{}, identity.Account{}, identity.Account{}, fail("account_operation_unavailable")
	}
	before, e := g.state.Identity.Resolve(p.Actor, p.AuthVersion)
	if e != nil {
		return identity.Book{}, identity.Account{}, identity.Account{}, fail("unauthorized")
	}
	next, e := g.state.Identity.ApplyProfile(p.Actor, g.state.Identity.Version(), draft.DisplayName)
	if e != nil {
		return identity.Book{}, identity.Account{}, identity.Account{}, fail(e.Error())
	}
	after, e := next.Resolve(p.Actor, p.AuthVersion)
	if e != nil {
		return identity.Book{}, identity.Account{}, identity.Account{}, fail("identity_invalid")
	}
	return next, before, after, nil
}
func accountPlanBinding(p Principal, plan AccountPlan) (identity.Binding, error) {
	raw, e := json.Marshal(struct {
		Selection     *SessionSelection
		Authority     string
		ID            string
		Policy        string
		Before, After identity.Account
	}{plan.SessionSelection, p.authority.id, plan.ID, plan.PasswordPolicy, plan.Before, plan.After})
	if e != nil {
		return identity.Binding{}, fail("identity_invalid")
	}
	// Bind the private grant incarnation and canonical metadata, never a password/verifier. This keeps
	// complete admitted scope/name metadata bound within the envelope AAD limit.
	metadata := sha256.Sum256(raw)
	return identity.NewBinding(p.Actor, p.Session, p.IdentityEpoch, p.AuthVersion, plan.IdentityVersion, plan.Version, plan.Operation, hex.EncodeToString(metadata[:]))
}
func (g *Gateway) accountPlanDigest(plan AccountPlan, reference string) string {
	raw, _ := json.Marshal(struct {
		Plan      AccountPlan
		Reference string
	}{plan, reference})
	mac := hmac.New(sha256.New, g.auditKey[:])
	mac.Write([]byte("account-plan-v1:"))
	mac.Write(raw)
	return hex.EncodeToString(mac.Sum(nil))
}
func (g *Gateway) accountNextState(p Principal, plan AccountPlan, book identity.Book, key string) (diskState, Job) {
	job := Job{ID: NewID(), PlanID: plan.ID, Actor: p.Actor, Operation: plan.Operation, Key: key, Digest: plan.Digest, Status: "succeeded", Version: g.state.Version, At: g.now()}
	next := clone(g.state)
	next.Identity = &book
	job.SessionSelection = cloneSessionSelection(plan.SessionSelection)
	next.Jobs = append(next.Jobs, cloneJob(job))
	next.Keys[p.Actor+":"+key] = job.ID
	next.Audit = append(next.Audit, Audit{JobID: job.ID, Actor: p.Actor, Action: plan.Operation, Digest: plan.Digest, Status: "succeeded", At: job.At})
	return next, job
}
func (g *Gateway) PreviewAccountChange(p Principal, draft AccountDraft, currentPassword string) (AccountPlan, error) {
	g.mu.Lock()
	draft.ServiceNames = append([]string{}, draft.ServiceNames...)
	_, _, _, e := g.profileCandidateLocked(p, draft)
	if e != nil {
		g.mu.Unlock()
		return AccountPlan{}, e
	}
	version, config := g.state.Identity.Version(), g.state.Version
	g.mu.Unlock()
	// Existing-password verification never stores input or creates a session.
	e = g.ReauthenticateIdentity(p, currentPassword)
	if e != nil {
		if e.Error() == "password_busy" {
			return AccountPlan{}, fail("password_busy")
		}
		return AccountPlan{}, fail("reauth_failed")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e = g.authorizeLocked(p, false); e != nil {
		return AccountPlan{}, e
	}
	if g.closed {
		return AccountPlan{}, fail("closed")
	}
	if g.state.Identity == nil || g.state.Identity.Version() != version {
		return AccountPlan{}, fail("identity_conflict")
	}
	if g.state.Version != config {
		return AccountPlan{}, fail("config_conflict")
	}
	candidate, before, after, e := g.profileCandidateLocked(p, draft)
	if e != nil {
		return AccountPlan{}, e
	}
	operation := profileOperation
	if draft.Operation == "access" {
		operation = accessOperation
	} else if draft.Operation == "scope" {
		operation = scopeOperation
	} else if draft.Operation == "sessions" {
		operation = selfSessionsOperation
		if draft.TargetID != p.Actor {
			operation = adminSessionsOperation
		}
	}
	return g.retainAccountApprovalLocked(p, operation, candidate, before, after, version, config, "", []byte{1})
}

func (g *Gateway) retainAccountApprovalLocked(p Principal, operation string, candidate identity.Book, before, after identity.Account, version, config uint64, policy string, secret []byte, selections ...*sessionCapture) (AccountPlan, error) {
	if e := g.authorizeLocked(p, false); e != nil {
		return AccountPlan{}, e
	}
	if g.closed {
		return AccountPlan{}, fail("closed")
	}
	if g.state.Identity == nil || g.state.Identity.Version() != version {
		return AccountPlan{}, fail("identity_conflict")
	}
	if g.state.Version != config {
		return AccountPlan{}, fail("config_conflict")
	}
	var e error
	if g.accountPlans == nil {
		g.accountPlans = map[string]*accountApproval{}
	}
	now := g.now()
	for id, approval := range g.accountPlans {
		if !now.Before(approval.plan.Expires) {
			g.accountIntents.Drop(approval.reference)
			delete(g.accountPlans, id)
		}
	}
	if len(g.accountPlans) >= 64 || len(g.state.Jobs) >= 10000 || len(g.state.Audit) >= 20000 {
		return AccountPlan{}, fail("capacity")
	}
	plan := AccountPlan{ID: NewID(), Actor: p.Actor, Operation: operation, PasswordPolicy: policy, Version: config, IdentityVersion: version, Before: before, After: after, Expires: now.Add(3 * time.Minute)}
	var selection *sessionCapture
	if len(selections) > 0 {
		selection = selections[0]
		plan.SessionSelection = selection.public(p)
		for _, a := range selection.authorities {
			if a.expires.Before(plan.Expires) {
				plan.Expires = a.expires
			}
		}
	}
	if p.authority.expires.Before(plan.Expires) {
		plan.Expires = p.authority.expires
	}
	// Worst-case escaped caller key is admitted before retaining any proof.
	capacityPlan := plan
	capacityPlan.Digest = strings.Repeat("f", 64)
	next, _ := g.accountNextState(p, capacityPlan, candidate, strings.Repeat("\x00", 128))
	if e = stateCapacity(next); e != nil {
		return AccountPlan{}, e
	}
	if g.accountIntents == nil {
		g.accountIntents, e = identity.NewIntents(g.now)
		if e != nil {
			return AccountPlan{}, fail(e.Error())
		}
	}
	binding, e := accountPlanBinding(p, plan)
	if e != nil {
		return AccountPlan{}, fail("identity_invalid")
	}
	// The sealed marker represents this exact successful reauthentication, not a
	// reusable password or a broad account-management permission.
	reference, e := g.accountIntents.Put(binding, secret)
	if e != nil {
		return AccountPlan{}, fail(e.Error())
	}
	plan.Digest = g.accountPlanDigest(plan, reference)
	stored := p
	stored.ServiceNames = maps.Clone(p.ServiceNames)
	g.accountPlans[plan.ID] = &accountApproval{selection: selection, plan: cloneAccountPlan(plan), principal: stored, binding: binding, reference: reference}
	return cloneAccountPlan(plan), nil
}

func (g *Gateway) CancelAccountChange(p Principal, id string) error {
	return g.CancelAccountChangeInFamily(p, id, "")
}
func (g *Gateway) CancelAccountChangeInFamily(p Principal, id, family string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, false); e != nil {
		return e
	}
	if g.closed {
		return fail("closed")
	}
	approval := g.accountPlans[id]
	if approval == nil {
		return fail("plan_missing")
	}
	if !sameAccountPrincipal(p, approval.principal) {
		return fail("approval_binding")
	}
	if !accountOperationFamily(approval.plan.Operation, family) {
		return fail("approval_family")
	}
	approval.cancelled = true
	g.accountIntents.Drop(approval.reference)
	return nil
}
func (g *Gateway) ExecuteAccountChange(p Principal, id, key string) (Job, error) {
	return g.ExecuteAccountChangeInFamily(p, id, key, "")
}
func (g *Gateway) ExecuteAccountChangeInFamily(p Principal, id, key, family string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, false); e != nil {
		return Job{}, e
	}
	if g.closed {
		return Job{}, fail("closed")
	}
	if len(key) < 3 || len(key) > 128 {
		return Job{}, fail("invalid_key")
	}
	index := p.Actor + ":" + key
	if oldID, ok := g.state.Keys[index]; ok {
		for _, job := range g.state.Jobs {
			if job.ID == oldID {
				if adminAccountOperation(job.Operation) && (p.Role != "owner" || p.Scoped) {
					return Job{}, fail("forbidden")
				}
				if job.Actor == p.Actor && job.PlanID == id && (selfAccountOperation(job.Operation) || adminAccountOperation(job.Operation)) {
					if !accountOperationFamily(job.Operation, family) {
						return Job{}, fail("approval_family")
					}
					return cloneJob(job), nil
				}
				return Job{}, fail("idempotency_conflict")
			}
		}
		return Job{}, fail("idempotency_conflict")
	}
	for _, job := range g.state.Jobs {
		if job.PlanID == id && job.Actor == p.Actor && (selfAccountOperation(job.Operation) || adminAccountOperation(job.Operation)) {
			return Job{}, fail("approval_consumed")
		}
	}
	approval := g.accountPlans[id]
	if approval == nil {
		return Job{}, fail("plan_missing")
	}
	if !sameAccountPrincipal(p, approval.principal) {
		return Job{}, fail("approval_binding")
	}
	plan := approval.plan
	if !accountOperationFamily(plan.Operation, family) {
		return Job{}, fail("approval_family")
	}
	if approval.cancelled {
		return Job{}, fail("cancelled")
	}
	if !g.now().Before(plan.Expires) {
		g.accountIntents.Drop(approval.reference)
		return Job{}, fail("approval_expired")
	}
	if g.state.Identity == nil || g.state.Identity.Version() != plan.IdentityVersion {
		return Job{}, fail("identity_conflict")
	}
	if g.state.Version != plan.Version {
		return Job{}, fail("config_conflict")
	}
	if len(g.state.Jobs) >= 10000 || len(g.state.Audit) >= 20000 {
		return Job{}, fail("capacity")
	}
	var next diskState
	var job Job
	if plan.Operation == createAccountOperation || plan.Operation == passwordAccountOperation {
		if plan.PasswordPolicy == "" || g.accountPolicy.Info().Fingerprint != plan.PasswordPolicy {
			return Job{}, fail("password_policy_unavailable")
		}
		raw, err := g.accountIntents.Take(approval.reference, approval.binding)
		if err != nil {
			return Job{}, fail("approval_expired")
		}
		defer clear(raw)
		approval.cancelled = true
		verifier, err := identity.ParsePrivateVerifier(raw)
		if err != nil {
			return Job{}, fail("identity_invalid")
		}
		book, err := g.credentialBookForPlanLocked(p, plan, verifier)
		if err != nil {
			return Job{}, err
		}
		next, job = g.accountNextState(p, plan, book, key)
		if err = stateCapacity(next); err != nil {
			return Job{}, err
		}
	} else if selectedSessionsOperation(plan.Operation) {
		book, e := g.validateSessionCaptureLocked(p, approval.selection, plan.IdentityVersion)
		if e != nil {
			return Job{}, e
		}
		next, job = g.accountNextState(p, plan, book, key)
		if e = stateCapacity(next); e != nil {
			return Job{}, e
		}
		proof, e := g.accountIntents.Take(approval.reference, approval.binding)
		if e != nil {
			return Job{}, fail("approval_expired")
		}
		valid := len(proof) == 1 && proof[0] == 1
		clear(proof)
		if !valid {
			return Job{}, fail("approval_binding")
		}
	} else {
		draft := AccountDraft{Operation: "profile", DisplayName: plan.After.DisplayName}
		if plan.Operation == accessOperation {
			draft = AccountDraft{Operation: "access", TargetID: plan.Before.ID, Role: plan.After.Role, Disabled: plan.After.Disabled}
		}
		if plan.Operation == scopeOperation {
			draft = AccountDraft{Operation: "scope", TargetID: plan.Before.ID, Scoped: plan.After.Scoped, ServiceNames: append([]string{}, plan.After.ServiceNames...)}
		}
		if plan.Operation == selfSessionsOperation || plan.Operation == adminSessionsOperation {
			draft = AccountDraft{Operation: "sessions", TargetID: plan.Before.ID}
		}
		book, _, _, e := g.profileCandidateLocked(p, draft)
		if e != nil {
			return Job{}, e
		}
		next, job = g.accountNextState(p, plan, book, key)
		if e = stateCapacity(next); e != nil {
			return Job{}, e
		}
		proof, e := g.accountIntents.Take(approval.reference, approval.binding)
		if e != nil {
			return Job{}, fail("approval_expired")
		}
		valid := len(proof) == 1 && proof[0] == 1
		clear(proof)
		if !valid {
			return Job{}, fail("approval_binding")
		}

	}
	if e := g.writer.Save(next); e != nil {
		g.fence(next)
		return Job{}, fail("outcome_unknown")
	}
	g.state = next
	g.discardStaleOIDCProofsLocked()
	g.refreshBusinessAuthLocked()
	if selectedSessionsOperation(plan.Operation) {
		for _, a := range approval.selection.authorities {
			a.retired = true
		}
	}
	g.invalidateFileAccessLocked()
	g.cancelInvalidBackendPreflightsLocked()
	// Any other identity-version-bound approval is now stale. Discard all sealed
	// material while retaining bounded records for explicit conflict responses.
	for _, other := range g.accountPlans {
		g.accountIntents.Drop(other.reference)
	}
	return cloneJob(job), nil
}
func ownAccountJobs(p Principal, jobs []Job) map[string]string {
	out := map[string]string{}
	for _, job := range jobs {
		if selfAccountOperation(job.Operation) && job.Actor == p.Actor && job.Service == "" {
			out[job.ID] = job.Digest + "|" + job.Operation
		}
	}
	return out
}
func ownAccountAudit(p Principal, a Audit, jobs map[string]string) bool {
	digest, ok := jobs[a.JobID]
	return ok && selfAccountOperation(a.Action) && a.Actor == p.Actor && a.Service == "" && digest == a.Digest+"|"+a.Action
}

// RevokeAccountSession retires the exact process-local grant and its approvals. It
// grants no action or identity authority and does not stop committed jobs.
func (g *Gateway) RevokeAccountSession(p Principal) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.matchesAuthorityLocked(p) {
		p.authority.retired = true
	}
	g.retireOIDCApprovalAuthorityLocked(p.authority)
	g.invalidateFileAccessLocked()
	for id, stage := range g.businessAuthStages {
		if stage.principal.authority == p.authority {
			delete(g.businessAuthStages, id)
		}
	}
	for id, plan := range g.plans {
		if plan.authority == p.authority && plan.Actor == p.Actor && plan.Session == p.Session {
			g.cancelBackendPreflightLocked(id)
			delete(g.plans, id)
			delete(g.ipdbPlans, id)
		}
	}
	for _, approval := range g.accountPlans {
		if sameAccountPrincipal(approval.principal, p) {
			approval.cancelled = true
			g.accountIntents.Drop(approval.reference)
		}
	}
}

// A route family is a native transport constraint, never action authorization.
// The core still validates authority, scope, one-use proof and live versions.
func accountOperationFamily(op, family string) bool {
	if family == "" {
		return true
	}
	switch family {
	case "profile":
		return op == profileOperation
	case "access":
		return op == accessOperation
	case "scope":
		return op == scopeOperation
	case "credential":
		return op == createAccountOperation || op == passwordAccountOperation
	case "sessions":
		return op == selfSessionsOperation || op == adminSessionsOperation
	case "sessions-selective":
		return selectedSessionsOperation(op)
	}
	return false
}
