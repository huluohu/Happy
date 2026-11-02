package core

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/identity"
	"io"
	"os"
	"slices"
	"strconv"
	"time"
)

type LocalIdentityDraft struct{ Operation, Username, DisplayName string }
type LocalIdentityPlan struct {
	ID               string           `json:"id"`
	Actor            string           `json:"actor"`
	Operation        string           `json:"operation"`
	PendingOperation string           `json:"pendingOperation,omitempty"`
	Version          uint64           `json:"version"`
	IdentityVersion  uint64           `json:"identityVersion"`
	Before           identity.Account `json:"before"`
	After            identity.Account `json:"after"`
	DisableServices  []string         `json:"disableServices"`
	PasswordPolicy   string           `json:"passwordPolicy,omitempty"`
	Expires          time.Time        `json:"expires"`
	Digest           string           `json:"digest"`
}
type localIdentityApproval struct {
	plan      LocalIdentityPlan
	epoch     string
	binding   identity.Binding
	reference string
}

func (localIdentityApproval) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private local identity approval]")
}
func cloneLocalPlan(p LocalIdentityPlan) LocalIdentityPlan {
	p.Before.ServiceNames = slices.Clone(p.Before.ServiceNames)
	p.After.ServiceNames = slices.Clone(p.After.ServiceNames)
	p.DisableServices = slices.Clone(p.DisableServices)
	return p
}
func localIdentityOperation(op string) bool {
	return op == "identity.local_initialize" || op == "identity.local_recover" || op == "identity.local_resume"
}
func (c *LocalIdentity) checkLocked() error {
	if c.g.closed || c.spent {
		return fail("local_custody_closed")
	}
	if !c.g.now().Before(c.expires) {
		c.spent = true
		if c.approval != nil {
			c.g.accountIntents.Drop(c.approval.reference)
			c.approval = nil
		}
		return fail("local_custody_expired")
	}
	info, e := os.Lstat(c.directory)
	if e != nil || !os.SameFile(c.directoryInfo, info) || !info.IsDir() || info.Mode().Perm() != 0700 || info.Mode()&os.ModeSymlink != 0 {
		return fail("local_custody_changed")
	}
	if e = localCheckAncestry(c.directory, false); e != nil {
		return e
	}
	dir, e := c.root.Open(".")
	if e != nil {
		return fail("local_custody_changed")
	}
	actual, se := dir.Stat()
	acl := localDescriptorACL(dir)
	dir.Close()
	uid, ok := localOwner(info)
	if se != nil || !os.SameFile(actual, info) || !ok || uid != uint64(os.Geteuid()) || !acl {
		return fail("local_custody_changed")
	}
	for _, v := range []struct {
		name  string
		old   []byte
		limit int
	}{{"state.json", c.source, stateMaxBytes}, {"state.json.identity-required", c.marker, 128}, {localJournalName, c.pending, stateMaxBytes + 8192}} {
		raw, e := localRead(c.root, v.name, v.limit)
		if e != nil {
			return e
		}
		same := bytes.Equal(raw, v.old) && (raw == nil) == (v.old == nil)
		clear(raw)
		if !same {
			return fail("local_source_changed")
		}
	}
	return nil
}
func (c *LocalIdentity) localMetadata(d LocalIdentityDraft) (LocalIdentityPlan, string, error) {
	s := c.g.state
	p := LocalIdentityPlan{ID: NewID(), Actor: "local-custody:" + strconv.Itoa(os.Geteuid()), Version: s.Version, Expires: c.expires, Before: identity.Account{ServiceNames: []string{}}, After: identity.Account{ServiceNames: []string{}}, DisableServices: []string{}}
	if s.Identity != nil {
		p.IdentityVersion = s.Identity.Version()
	}
	if c.pending != nil {
		return p, "", fail("local_resume_required")
	}
	if c.g.accountPolicy.Info().Fingerprint == "" {
		return p, "", fail("password_policy_unavailable")
	}
	p.PasswordPolicy = c.g.accountPolicy.Info().Fingerprint
	for _, svc := range s.Services {
		if svc.Enabled {
			p.DisableServices = append(p.DisableServices, svc.Name)
		}
	}
	switch d.Operation {
	case "initialize":
		if s.Identity != nil || c.marker != nil || s.Schema != 2 || s.WriteBlocked {
			return p, "", fail("local_initialize_unavailable")
		}
		for _, j := range s.Jobs {
			if j.Status == "running" || j.Status == "unknown" {
				return p, "", fail("local_initialize_unresolved_jobs")
			}
		}
		a := identity.Account{Username: d.Username, DisplayName: d.DisplayName, Role: "owner", ServiceNames: []string{}}
		if !identity.ValidNewAccount(a) {
			return p, "", fail("identity_invalid")
		}
		a.ID = identity.NewAccountID()
		a.Revision = 1
		a.AuthVersion = 1
		p.After = a
		p.Operation = "identity.local_initialize"
	default:
		return p, "", fail("local_operation_unavailable")
	}
	return p, identity.NewAccountID(), nil
}
func (c *LocalIdentity) binding(p LocalIdentityPlan, epoch string) (identity.Binding, error) {
	raw, _ := json.Marshal(struct {
		Plan            LocalIdentityPlan
		Source, Journal [32]byte
		Epoch           string
	}{p, c.sourceHash, sha256.Sum256(c.pending), epoch})
	defer clear(raw)
	sum := sha256.Sum256(raw)
	return identity.NewLocalBinding(p.Actor, c.session, c.generation, p.IdentityVersion, p.Version, p.Operation, hex.EncodeToString(sum[:]))
}
func (c *LocalIdentity) candidate(p LocalIdentityPlan, epoch string, v identity.Verifier) (diskState, Job, error) {
	var next diskState
	next = clone(c.g.state)
	var book identity.Book
	var e error
	{
		a := p.After
		a.ID = ""
		a.Revision = 0
		a.AuthVersion = 0
		book, e = identity.NewBookReserved(a, v, p.After.ID, epoch)
	}
	if e != nil {
		return next, Job{}, fail(e.Error())
	}
	next.Identity = &book
	if next.Schema < 3 {
		next.Schema = 3
	}
	next.WriteBlocked = false
	if len(p.DisableServices) > 0 {
		if next.Version == ^uint64(0) || len(next.Snapshots) >= 128 {
			return next, Job{}, fail("capacity")
		}
		next.Snapshots = append(next.Snapshots, ConfigSnapshot{Version: next.Version, Services: slices.Clone(next.Services)})
		next.Version++
		for i := range next.Services {
			next.Services[i].Enabled = false
		}
	}
	next.Runtime = map[string]string{}
	for _, svc := range next.Services {
		next.Runtime[svc.Name] = "stopped"
	}
	next.AppliedVersion = next.Version
	for i := range next.Jobs {
		if next.Jobs[i].Status == "running" {
			j := &next.Jobs[i]
			j.Status = "unknown"
			j.Code = "interrupted"
			next.Audit = append(next.Audit, Audit{JobID: j.ID, Actor: j.Actor, Action: "recovery", Digest: j.Digest, Status: "unknown", At: c.g.now(), Service: j.Service})
		}
	}
	if len(next.Jobs) >= 10000 || len(next.Audit) >= 20000 {
		return next, Job{}, fail("capacity")
	}
	job := Job{ID: NewID(), PlanID: p.ID, Actor: p.Actor, Operation: p.Operation, Digest: p.Digest, Status: "succeeded", Version: next.Version, At: c.g.now()}
	next.Jobs = append(next.Jobs, job)
	next.Audit = append(next.Audit, Audit{JobID: job.ID, Actor: job.Actor, Action: p.Operation, Digest: p.Digest, Status: job.Status, At: job.At})
	next.Keys[p.Actor+":"+p.ID] = job.ID
	if e := stateCapacity(next); e != nil {
		return next, Job{}, e
	}
	return next, job, nil
}
func (c *LocalIdentity) Preview(d LocalIdentityDraft, newPassword string) (LocalIdentityPlan, error) {
	if d.Operation == "recover" || d.Operation == "resume" {
		return LocalIdentityPlan{}, fail("local_recovery_authorization_required")
	}
	if c == nil || c.localIdentityData == nil || c.g == nil {
		return LocalIdentityPlan{}, fail("local_custody_closed")
	}
	c.g.mu.Lock()
	defer c.g.mu.Unlock()
	if e := c.checkLocked(); e != nil {
		return LocalIdentityPlan{}, e
	}
	if c.approval != nil {
		return LocalIdentityPlan{}, fail("local_plan_pending")
	}
	p, epoch, e := c.localMetadata(d)
	if e != nil {
		return LocalIdentityPlan{}, e
	}
	var v identity.Verifier
	v, e = c.g.accountPolicy.PasswordsFor(p.After.Username, p.After.DisplayName).Hash(newPassword)
	if e != nil {
		return LocalIdentityPlan{}, fail(e.Error())
	}
	secret, e := v.MarshalPrivate()
	if e != nil {
		return LocalIdentityPlan{}, fail("identity_invalid")
	}
	defer clear(secret)
	if e = c.checkLocked(); e != nil {
		return LocalIdentityPlan{}, e
	}
	// Preflight with the final-size keyed digest before retaining any grant.
	mac := hmac.New(sha256.New, c.g.auditKey[:])
	raw, _ := json.Marshal(p)
	mac.Write(raw)
	mac.Write(secret)
	p.Digest = hex.EncodeToString(mac.Sum(nil))
	clear(raw)
	if _, _, e = c.candidate(p, epoch, v); e != nil {
		return LocalIdentityPlan{}, e
	}
	if c.g.accountIntents == nil {
		c.g.accountIntents, e = identity.NewIntents(c.g.now)
		if e != nil {
			return LocalIdentityPlan{}, fail(e.Error())
		}
	}
	binding, e := c.binding(p, epoch)
	if e != nil {
		return LocalIdentityPlan{}, fail(e.Error())
	}
	ref, e := c.g.accountIntents.Put(binding, secret)
	if e != nil {
		return LocalIdentityPlan{}, fail(e.Error())
	}
	c.approval = &localIdentityApproval{plan: p, epoch: epoch, binding: binding, reference: ref}
	return cloneLocalPlan(p), nil
}
func (c *LocalIdentity) Cancel(id string) error {
	if c == nil || c.localIdentityData == nil || c.g == nil {
		return fail("local_custody_closed")
	}
	c.g.mu.Lock()
	defer c.g.mu.Unlock()
	if c.approval == nil || c.approval.plan.ID != id {
		return fail("local_plan_unavailable")
	}
	c.g.accountIntents.Drop(c.approval.reference)
	c.approval = nil
	c.spent = true
	return nil
}
func (c *LocalIdentity) Execute(id string, confirm bool) (Job, error) {
	if c == nil || c.localIdentityData == nil || c.g == nil {
		return Job{}, fail("local_custody_closed")
	}
	c.g.mu.Lock()
	defer c.g.mu.Unlock()
	if e := c.checkLocked(); e != nil {
		return Job{}, e
	}
	a := c.approval
	if a == nil || a.plan.ID != id || !confirm {
		return Job{}, fail("local_plan_unavailable")
	}
	if a.plan.Operation != "identity.local_initialize" {
		c.approval = nil
		if c.g.accountIntents != nil {
			c.g.accountIntents.Drop(a.reference)
		}
		c.spent = true
		return Job{}, fail("local_recovery_authorization_required")
	}
	c.approval = nil
	defer c.g.accountIntents.Drop(a.reference)
	if !c.g.now().Before(a.plan.Expires) {
		return Job{}, fail("local_plan_expired")
	}
	binding, e := c.binding(a.plan, a.epoch)
	if e != nil {
		return Job{}, fail(e.Error())
	}
	secret, e := c.g.accountIntents.Take(a.reference, binding)
	if e != nil {
		return Job{}, fail(e.Error())
	}
	defer clear(secret)
	v, e := identity.ParsePrivateVerifier(secret)
	if e != nil {
		return Job{}, fail("identity_invalid")
	}
	next, job, e := c.candidate(a.plan, a.epoch, v)
	if e != nil {
		return Job{}, e
	}
	if e = c.commit(next, a.plan); e != nil {
		c.spent = true
		job.Status = "unknown"
		job.Code = "outcome_unknown"
		return job, fail("outcome_unknown")
	}
	c.g.state = next
	c.spent = true // one successful local transition per custody lifetime
	return job, nil
}
