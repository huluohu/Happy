package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"happy.local/happy/internal/oidcauth"
	"strings"
	"time"
)

type oidcRuntime struct {
	client     *oidcauth.Client
	revision   uint64
	generation string
}
type oidcAttempt struct {
	runtime                      *oidcRuntime
	provider, state              string
	binding                      [32]byte
	identityVersion, oidcVersion uint64
	epoch                        string
	expires                      time.Time
	inflight                     bool
	ctx                          context.Context
	cancel                       context.CancelFunc
}
type oidcSessionSource struct{ provider, mapping string }
type OIDCLoginProvider struct {
	ProviderID  string `json:"providerID"`
	Issuer      string `json:"issuer"`
	RedirectURI string `json:"redirectURI"`
}

// Native provisioning is an immutable local snapshot. Test exact membership
// instead of advertising every confidential login when any credential file is
// present. Other approved resolvers may perform external I/O, so their secret
// resolution remains in the token exchange, never under the gateway lock.
func (g *Gateway) oidcProviderCredentialReadyLocked(config oidcauth.Config) bool {
	if config.ClientAuth == "none" {
		return true
	}
	if native, ok := g.oidcCredentials.(*OIDCCredentials); ok {
		return native.hasClientSecret(config.ProviderID)
	}
	return g.oidcCredentials != nil
}

func (g *Gateway) OIDCLoginProviders() []OIDCLoginProvider {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := []OIDCLoginProvider{}
	if g.closed || g.state.WriteBlocked || g.state.Identity == nil || g.state.OIDC == nil {
		return out
	}
	for _, p := range g.state.OIDC.Providers {
		if p.Enabled && g.oidcProviderCredentialReadyLocked(p.Config) {
			out = append(out, OIDCLoginProvider{p.Config.ProviderID, p.Config.Issuer, p.Config.RedirectURI})
		}
	}
	return out
}
func oidcBrowserBinding(raw string) ([32]byte, bool) {
	if raw == "" || len(raw) > 512 {
		return [32]byte{}, false
	}
	return sha256.Sum256([]byte(raw)), true
}
func oidcClientBinding(a *oidcAttempt) string { return hex.EncodeToString(a.binding[:]) }
func (g *Gateway) pruneOIDCAttemptsLocked() {
	for a := range g.oidcAttempts {
		if !g.now().Before(a.expires) || a.ctx.Err() != nil {
			g.dropOIDCAttemptLocked(a)
		}
	}
}
func (g *Gateway) dropOIDCAttemptLocked(a *oidcAttempt) {
	a.cancel()
	if a.state != "" {
		a.runtime.client.Cancel(oidcClientBinding(a), a.state)
	}
	delete(g.oidcAttempts, a)
}
func (g *Gateway) cancelOIDCAttemptsLocked() {
	for a := range g.oidcAttempts {
		g.dropOIDCAttemptLocked(a)
	}
}
func (g *Gateway) retireOIDCSessionsLocked(provider, mapping string) {
	for a, source := range g.oidcSessions {
		if (provider != "" && source.provider == provider) || (mapping != "" && source.mapping == mapping) {
			a.retired = true
			g.retireOIDCApprovalAuthorityLocked(a)
			delete(g.oidcSessions, a)
		} else if a.retired || !g.now().Before(a.expires) {
			delete(g.oidcSessions, a)
		}
	}
}
func (g *Gateway) retireOIDCApprovalAuthorityLocked(authority *principalAuthority) {
	if authority == nil {
		return
	}
	for _, a := range g.oidcPlans {
		if a.principal.authority == authority {
			a.spent = true
			if g.accountIntents != nil {
				g.accountIntents.Drop(a.reference)
			}
		}
	}
}
func (g *Gateway) discardStaleOIDCProofsLocked() {
	for _, a := range g.oidcPlans {
		if g.state.Identity == nil || a.plan.IdentityVersion != g.state.Identity.Version() || a.epoch != g.state.Identity.Epoch() {
			if g.accountIntents != nil {
				g.accountIntents.Drop(a.reference)
			}
		}
	}
}
func (g *Gateway) closeOIDCLocked() {
	g.cancelOIDCAttemptsLocked()
	for id, runtime := range g.oidcClients {
		runtime.client.Close()
		delete(g.oidcClients, id)
	}
	for a := range g.oidcSessions {
		a.retired = true
	}
	clear(g.oidcSessions)
	for _, a := range g.oidcPlans {
		a.spent = true
		if g.accountIntents != nil {
			g.accountIntents.Drop(a.reference)
		}
	}
	clear(g.oidcPlans)
}
func (g *Gateway) oidcAttemptLiveLocked(a *oidcAttempt) bool {
	_, exists := g.oidcAttempts[a]
	return exists && !g.closed && !g.state.WriteBlocked && g.state.Identity != nil && g.state.Identity.Epoch() == a.epoch && g.state.Identity.Version() == a.identityVersion && g.oidcVersionLocked() == a.oidcVersion && g.oidcClients[a.provider] == a.runtime && a.ctx.Err() == nil && g.now().Before(a.expires)
}
func (g *Gateway) BeginOIDC(ctx context.Context, providerID, browserBinding string) (oidcauth.Authorization, error) {
	b, ok := oidcBrowserBinding(browserBinding)
	if !ok || ctx == nil || ctx.Err() != nil {
		return oidcauth.Authorization{}, fail("oidc_authentication_failed")
	}
	g.mu.Lock()
	if g.closed || g.state.WriteBlocked || g.state.Identity == nil {
		g.mu.Unlock()
		return oidcauth.Authorization{}, fail("oidc_authentication_failed")
	}
	provider, exists := g.oidcProviderLocked(providerID)
	if !exists || !provider.Enabled || !g.oidcProviderCredentialReadyLocked(provider.Config) {
		g.mu.Unlock()
		return oidcauth.Authorization{}, fail("oidc_authentication_failed")
	}
	g.pruneOIDCAttemptsLocked()
	if len(g.oidcAttempts) >= 256 {
		g.mu.Unlock()
		return oidcauth.Authorization{}, fail("oidc_authentication_failed")
	}
	if g.oidcClients == nil {
		g.oidcClients = map[string]*oidcRuntime{}
	}
	runtime := g.oidcClients[providerID]
	if runtime == nil {
		roots := g.oidcRoots
		if provisioned, ok := g.oidcCredentials.(*OIDCCredentials); ok {
			selected, e := provisioned.issuerRoots(provider.Config)
			if e != nil {
				g.mu.Unlock()
				return oidcauth.Authorization{}, fail("oidc_authentication_failed")
			}
			if selected != nil {
				roots = selected
			}
		}
		client, e := oidcauth.New(provider.Config, oidcauth.NetworkPolicy{Endpoints: provider.Pins, RootCAs: roots}, g.oidcCredentials)
		if e != nil {
			g.mu.Unlock()
			return oidcauth.Authorization{}, fail("oidc_authentication_failed")
		}
		runtime = &oidcRuntime{client: client, revision: provider.Revision, generation: NewID()}
		g.oidcClients[providerID] = runtime
	}
	work, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	a := &oidcAttempt{runtime: runtime, provider: providerID, binding: b, identityVersion: g.state.Identity.Version(), oidcVersion: g.oidcVersionLocked(), epoch: g.state.Identity.Epoch(), expires: g.now().Add(5 * time.Minute), ctx: work, cancel: cancel}
	if g.oidcAttempts == nil {
		g.oidcAttempts = map[*oidcAttempt]struct{}{}
	}
	g.oidcAttempts[a] = struct{}{}
	g.oidcWorkers.Add(1)
	g.mu.Unlock()
	defer g.oidcWorkers.Done()
	request, stop := context.WithCancel(ctx)
	defer stop()
	detach := context.AfterFunc(work, stop)
	defer detach()
	authorization, e := runtime.client.Begin(request, oidcClientBinding(a))
	g.mu.Lock()
	defer g.mu.Unlock()
	if e != nil || !g.oidcAttemptLiveLocked(a) {
		if authorization.State != "" {
			runtime.client.Cancel(oidcClientBinding(a), authorization.State)
		}
		g.dropOIDCAttemptLocked(a)
		return oidcauth.Authorization{}, fail("oidc_authentication_failed")
	}
	a.state = authorization.State
	if authorization.ExpiresAt.Before(a.expires) {
		a.expires = authorization.ExpiresAt
	}
	return authorization, nil
}
func (g *Gateway) CancelOIDCLogin(providerID, browserBinding, state string) {
	b, ok := oidcBrowserBinding(browserBinding)
	if !ok {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for a := range g.oidcAttempts {
		if a.provider == providerID && a.binding == b && a.state == state {
			g.dropOIDCAttemptLocked(a)
		}
	}
}
func (g *Gateway) InvalidateOIDCBrowser(browserBinding string) {
	b, ok := oidcBrowserBinding(browserBinding)
	if !ok {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for a := range g.oidcAttempts {
		if a.binding == b {
			g.dropOIDCAttemptLocked(a)
		}
	}
}

// CompleteOIDC is the only external-authentication authority bridge. Callers
// supply an opaque transport intent and freshly generated session ID, never a
// VerifiedIdentity or account/role assertion. The gateway owns every verifier.
func (g *Gateway) CompleteOIDC(ctx context.Context, providerID, browserBinding, sessionID string, callback oidcauth.Callback) (Principal, error) {
	b, ok := oidcBrowserBinding(browserBinding)
	if !ok || ctx == nil || ctx.Err() != nil || strings.TrimSpace(sessionID) == "" || len(sessionID) > 256 {
		return Principal{}, fail("oidc_authentication_failed")
	}
	g.mu.Lock()
	g.pruneOIDCAttemptsLocked()
	var a *oidcAttempt
	for candidate := range g.oidcAttempts {
		if candidate.provider == providerID && candidate.state == callback.State && candidate.binding == b {
			a = candidate
			break
		}
	}
	if a == nil || a.inflight || !g.oidcAttemptLiveLocked(a) {
		g.mu.Unlock()
		return Principal{}, fail("oidc_authentication_failed")
	}
	a.inflight = true
	g.oidcWorkers.Add(1)
	g.mu.Unlock()
	defer g.oidcWorkers.Done()
	defer func() { g.mu.Lock(); g.dropOIDCAttemptLocked(a); g.mu.Unlock() }()
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	detach := context.AfterFunc(a.ctx, cancel)
	defer detach()
	verified, e := a.runtime.client.Complete(work, oidcClientBinding(a), callback)
	g.mu.Lock()
	defer g.mu.Unlock()
	if e != nil || work.Err() != nil || !g.oidcAttemptLiveLocked(a) || !verified.Verified() {
		return Principal{}, fail("oidc_authentication_failed")
	}
	provider, exists := g.oidcProviderLocked(providerID)
	if !exists || !provider.Enabled || provider.Revision != a.runtime.revision || verified.ProviderID() != providerID || verified.Issuer() != provider.Config.Issuer {
		return Principal{}, fail("oidc_authentication_failed")
	}
	var mapping OIDCMapping
	for _, m := range g.state.OIDC.Mappings {
		if m.Enabled && m.ProviderID == providerID && m.Issuer == verified.Issuer() && m.Subject == verified.Subject() {
			mapping = m
			break
		}
	}
	if mapping.ID == "" {
		return Principal{}, fail("oidc_authentication_failed")
	}
	var accountID string
	var authVersion uint64
	for _, account := range g.state.Identity.Accounts() {
		if account.ID == mapping.AccountID {
			accountID = account.ID
			authVersion = account.AuthVersion
			break
		}
	}
	account, e := g.state.Identity.Resolve(accountID, authVersion)
	if e != nil {
		return Principal{}, fail("oidc_authentication_failed")
	}
	p := Principal{Actor: account.ID, Session: sessionID, Role: account.Role, Scoped: account.Scoped, ServiceNames: map[string]bool{}, AuthVersion: account.AuthVersion, IdentityEpoch: g.state.Identity.Epoch()}
	for _, name := range account.ServiceNames {
		p.ServiceNames[name] = true
	}
	g.retireOIDCSessionsLocked("", "")
	if e = g.mintAuthorityLocked(&p); e != nil {
		return Principal{}, fail("oidc_authentication_failed")
	}
	if e = g.authorizeLocked(p, false); e != nil {
		p.authority.retired = true
		return Principal{}, fail("oidc_authentication_failed")
	}
	if g.oidcSessions == nil {
		g.oidcSessions = map[*principalAuthority]oidcSessionSource{}
	}
	g.oidcSessions[p.authority] = oidcSessionSource{providerID, mapping.ID}
	return p, nil
}
