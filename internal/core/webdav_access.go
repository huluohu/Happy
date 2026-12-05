package core

import (
	"context"
	"happy.local/happy/internal/webdavservice"
	"net/http"
)

// Business WebDAV authority deliberately has no management-session pointer.
// Only a verified Basic business user can look up an explicitly approved stable
// subject binding. Usernames and credential generations never create subjects.
type webdavAccess struct {
	gateway                              *Gateway
	business                             *businessAuthRuntime
	service, resource, username, subject string
	accountID                            string
	readOnly                             bool
}

func (a *webdavAccess) ServiceID() string        { return a.resource }
func (a *webdavAccess) SubjectID() string        { return a.subject }
func (a *webdavAccess) Context() context.Context { return a.business.ctx }
func (a *webdavAccess) Close()                   {}
func (a *webdavAccess) ReadOnly() bool           { return a.readOnly }
func (a *webdavAccess) validLocked() bool {
	g := a.gateway
	b := a.business
	if b == nil || b.ctx.Err() != nil || !g.businessBindingLiveLocked(b) {
		return false
	}
	guard, ok := g.webdavGuardLocked(a.resource, a.service)
	if !ok || guard.OwnerID != b.binding.actor || guard.IdentityEpoch != b.binding.identityEpoch {
		return false
	}
	account, storage, active := webdavSubject(guard.Subjects, a.username)
	return active && account.SubjectID == a.accountID && storage == a.subject &&
		(account.ReadOnlyFor != "") == a.readOnly
}
func (a *webdavAccess) Check() error {
	g := a.gateway
	g.mu.Lock()
	defer g.mu.Unlock()
	if !a.validLocked() {
		return fail("webdav_forbidden")
	}
	return nil
}
func (a *webdavAccess) AdmitMutation(commit func() error) error {
	if commit == nil || a.readOnly {
		return fail("webdav_forbidden")
	}
	g := a.gateway
	g.mu.Lock()
	defer g.mu.Unlock()
	// Credential replacement, identity revocation, stop and fencing publish under
	// this exact mutex. The prepared manifest publication linearizes against them.
	if !a.validLocked() {
		return fail("webdav_forbidden")
	}
	return commit()
}
func (g *Gateway) webdavAuthority(f *forward, s Spec) webdavservice.Authority {
	return func(r *http.Request) (webdavservice.Access, error) {
		b := f.businessAuth.Load()
		if r.TLS == nil || b == nil || !b.valid() || s.HTTPAuth == nil || s.HTTPAuth.Mode != "basic" || len(s.HTTPAuth.ExcludedPaths) != 0 || b.binding.service != s.Name || b.binding.policyDigest != digest(s) {
			return nil, fail("business_auth_locked")
		}
		user, password, ok := r.BasicAuth()
		values := r.Header.Values("Authorization")
		if !ok || len(values) != 1 || len(values[0]) > 2048 {
			return nil, fail("business_auth_required")
		}
		if !b.allowAttempt(r) {
			return nil, fail("business_auth_busy")
		}
		verified, e := b.verify(r, user, password)
		if e != nil || !verified {
			return nil, fail("business_auth_required")
		}
		b.successfulAttempt(r)
		g.mu.Lock()
		defer g.mu.Unlock()
		guard, ok := g.webdavGuardLocked(s.WebDAV.ResourceID, s.Name)
		if !ok || !g.businessBindingLiveLocked(b) {
			return nil, fail("webdav_forbidden")
		}
		account, storage, active := webdavSubject(guard.Subjects, user)
		if active {
			a := &webdavAccess{gateway: g, business: b, service: s.Name, resource: guard.ResourceID, username: user, subject: storage, accountID: account.SubjectID, readOnly: account.ReadOnlyFor != ""}
			if a.validLocked() {
				return a, nil
			}
		}
		return nil, fail("webdav_subject_unbound")
	}
}
