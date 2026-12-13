package core

import (
	"context"
	"crypto/tls"
	"happy.local/happy/internal/ftpservice"
	"happy.local/happy/internal/identity"
	"net/netip"
	"strings"
	"time"
)

type ftpTLSStage struct {
	stage   frontendTLSStage
	service string
}

// These typed adapters reuse cryptographic custody primitives but never pretend
// an FTP endpoint is an HTTP Spec. Purpose maps make generic HTTP stages unusable.
func (g *Gateway) StageFTPBusinessAuth(ctx context.Context, p Principal, name string, users []BusinessAuthUserInput) (BusinessAuthStage, error) {
	if !namePattern.MatchString(name) {
		return BusinessAuthStage{}, fail("ftp_invalid")
	}
	for _, u := range users {
		if strings.EqualFold(u.Username, "anonymous") {
			return BusinessAuthStage{}, fail("ftp_invalid")
		}
	}
	stage, e := g.StageBusinessAuthUsers(ctx, p, "ftpc-"+ftpHash(name)[:24], users)
	if e != nil {
		return stage, e
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ftp == nil || g.closed {
		return BusinessAuthStage{}, fail("closed")
	}
	g.ftp.credentialStages[stage.ID] = name
	return stage, nil
}
func (g *Gateway) StageFTPTLSMaterial(p Principal, name, certificate string, version uint64, key []byte) (frontendTLSMaterial, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.ftpOwnerLocked(p, true); e != nil {
		return frontendTLSMaterial{}, e
	}
	if !namePattern.MatchString(name) || version != g.state.Version {
		return frontendTLSMaterial{}, fail("config_conflict")
	}
	cert, e := g.frontendCertificateLocked(certificate)
	if e != nil {
		return frontendTLSMaterial{}, e
	}
	if g.frontendTLSProvider == nil {
		g.frontendTLSProvider, e = newFrontendTLSProvider()
		if e != nil {
			return frontendTLSMaterial{}, e
		}
	}
	binding := frontendTLSMaterialBinding{Owner: p.Actor, Certificate: certificate, Revision: g.state.Version + 1}
	material, e := g.frontendTLSProvider.stage(binding, []byte(cert.CertificatePEM), key, g.now())
	if e != nil {
		return frontendTLSMaterial{}, e
	}
	g.ftp.materialStages[material.ID] = ftpTLSStage{service: name, stage: frontendTLSStage{public: material, binding: binding, principal: p, version: version, identityVersion: g.state.Identity.Version(), certificateSHA256: cert.CertificateSHA256}}
	return material, nil
}
func (g *Gateway) ftpGrantLiveLocked(r *ftpRun) bool {
	if r == nil || g.closed || g.state.WriteBlocked || r.ctx.Err() != nil || g.state.Identity == nil || g.state.Identity.Epoch() != r.principal.IdentityEpoch {
		return false
	}
	account, e := g.state.Identity.Resolve(r.principal.Actor, r.principal.AuthVersion)
	if e != nil || account.Role != "owner" || account.Scoped {
		return false
	}
	record, ok := g.ftpRecordLocked(r.record.Name)
	if !ok || !record.Enabled || record.Phase != "ready" || record.Digest != r.record.Digest || record.OwnerID != r.principal.Actor || g.ftp.active[record.Name] != r {
		return false
	}
	cert, e := g.frontendCertificateLocked(record.Certificate)
	if e != nil || cert.CertificateSHA256 != record.CertificateSHA256 || g.frontendTLSProvider == nil {
		return false
	}
	provider := g.frontendTLSProvider
	provider.mu.RLock()
	defer provider.mu.RUnlock()
	entry := provider.entries[record.MaterialID]
	return !provider.closed && entry != nil && !entry.locked && entry.active && entry.binding == r.binding && g.now().Before(entry.public.Expires)
}
func (g *Gateway) refreshFTPAuthLocked() {
	if g.ftp == nil {
		return
	}
	for _, r := range g.ftp.active {
		if r.ready && !g.ftpGrantLiveLocked(r) {
			r.cancel()
			if r.service != nil {
				r.service.Revoke()
			}
		}
	}
}

type ftpBusinessAuthority struct {
	gateway *Gateway
	run     *ftpRun
}

func (a ftpBusinessAuthority) Authenticate(ctx context.Context, peer netip.Addr, user, password string) (ftpservice.Access, error) {
	g, r := a.gateway, a.run
	g.mu.Lock()
	if !g.ftpGrantLiveLocked(r) {
		g.mu.Unlock()
		return nil, fail("ftp_forbidden")
	}
	now := g.now()
	key := peer.String()
	rate := r.rates[key]
	if now.Sub(rate.start) > time.Minute {
		rate = businessAuthRate{start: now}
	}
	if rate.count >= 8 || len(r.rates) > 64 {
		g.mu.Unlock()
		return nil, fail("ftp_busy")
	}
	rate.count++
	r.rates[key] = rate
	verifier, member := r.users[user]
	if !member {
		verifier = r.fallback
	}
	g.mu.Unlock()
	select {
	case businessVerifyBudget <- struct{}{}:
		defer func() { <-businessVerifyBudget }()
	default:
		return nil, fail("password_busy")
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	ok, e := (*identity.Passwords)(nil).Verify(password, verifier)
	g.mu.Lock()
	defer g.mu.Unlock()
	if e != nil || !ok || !member || ctx.Err() != nil || !g.ftpGrantLiveLocked(r) {
		return nil, fail("ftp_forbidden")
	}
	for _, subject := range r.record.Subjects {
		if subject.Username == user {
			// Check after the password work, under the same lock as retirement.
			lease := r.subjects[subject.SubjectID]
			if lease == nil || lease.ctx.Err() != nil {
				return nil, fail("ftp_forbidden")
			}
			lease.open++
			return &ftpBusinessAccess{authority: a, subject: subject.SubjectID, lease: lease}, nil
		}
	}
	return nil, fail("ftp_forbidden")
}

type ftpBusinessAccess struct {
	lease     *ftpSubjectLease
	closed    bool
	authority ftpBusinessAuthority
	subject   string
}

func (a *ftpBusinessAccess) ServiceID() string        { return a.authority.run.record.ResourceID }
func (a *ftpBusinessAccess) SubjectID() string        { return a.subject }
func (a *ftpBusinessAccess) Context() context.Context { return a.lease.ctx }
func (a *ftpBusinessAccess) Close() {
	g := a.authority.gateway
	g.mu.Lock()
	defer g.mu.Unlock()
	if !a.closed {
		a.closed = true
		a.lease.open--
	}
}
func (a *ftpBusinessAccess) Check() error {
	g := a.authority.gateway
	g.mu.Lock()
	defer g.mu.Unlock()
	if a.closed || a.lease.ctx.Err() != nil || !g.ftpGrantLiveLocked(a.authority.run) {
		return fail("ftp_forbidden")
	}
	return nil
}
func (a *ftpBusinessAccess) AdmitMutation(commit func() error) error {
	g := a.authority.gateway
	g.mu.Lock()
	defer g.mu.Unlock()
	if commit == nil || a.closed || a.lease.ctx.Err() != nil || !g.ftpGrantLiveLocked(a.authority.run) {
		return fail("ftp_forbidden")
	}
	return commit()
}
func (g *Gateway) ftpTLSLocked(r FTPRecord) (*tls.Config, error) {
	binding := frontendTLSMaterialBinding{Owner: r.OwnerID, Certificate: r.Certificate, Revision: r.MaterialRevision}
	if e := g.frontendTLSProvider.activate(r.MaterialID, binding, g.now()); e != nil {
		return nil, e
	}
	cert, e := g.frontendTLSProvider.referenceCertificate(r.MaterialID, binding, g.now())
	if e != nil {
		return nil, e
	}
	if certificateHash(cert.Certificate[0]) != r.LeafSHA256 {
		return nil, fail("ftp_invalid")
	}
	return &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12}, nil
}
