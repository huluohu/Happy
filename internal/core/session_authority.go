package core

import (
	"crypto/sha256"
	"fmt"
	"io"
	"sort"
	"time"
)

// A session ends after SessionIdleWindow without a request, counted from the
// last one, and never outlives its limit counted from sign-in.
const (
	SessionIdleWindow      = 30 * time.Minute
	SessionLimit           = 12 * time.Hour
	RememberedSessionLimit = 30 * 24 * time.Hour
)
const sessionAuthorityLimit = 4096

// Unknown is deliberately the default for shared authentication minting.
type authoritySource uint8

const (
	authoritySourceUnknown authoritySource = iota
	authoritySourceLocalPassword
)

// Process-local, pointer-bound claims. No raw cookie is retained here or persisted.
type principalAuthority struct {
	source           authoritySource
	id, actor, epoch string
	sessionDigest    [32]byte
	authVersion      uint64
	created, expires time.Time
	window, limit    time.Duration
	// ceiling is set when an approved device grant bounds the session.
	ceiling time.Time
	retired bool
	issued  bool
	label   string
}

// touch moves the idle deadline forward with a request, never past the limit
// or the device grant, and never backwards.
func (a *principalAuthority) touch(now time.Time) {
	deadline := now.Add(a.window)
	if limit := a.created.Add(a.limit); deadline.After(limit) {
		deadline = limit
	}
	if !a.ceiling.IsZero() && deadline.After(a.ceiling) {
		deadline = a.ceiling
	}
	if deadline.After(a.expires) {
		a.expires = deadline
	}
}

func (Principal) MarshalJSON() ([]byte, error) { return []byte("{}"), nil }
func (Principal) Format(s fmt.State, _ rune)   { io.WriteString(s, "[private principal]") }

func (g *Gateway) matchesAuthorityLocked(p Principal) bool {
	a := p.authority
	return a != nil && g.sessionAuthorities[a.id] == a && a.actor == p.Actor && a.epoch == p.IdentityEpoch && a.authVersion == p.AuthVersion && a.sessionDigest == sha256.Sum256([]byte(p.Session))
}
func (g *Gateway) liveAuthorityLocked(p Principal) bool {
	return g.matchesAuthorityLocked(p) && !p.authority.retired && g.now().Before(p.authority.expires) && g.deviceSourceLiveLocked(p.authority)
}
func (g *Gateway) mintAuthorityLocked(p *Principal) error {
	now := g.now()
	for id, a := range g.sessionAuthorities {
		if !now.Before(a.expires) {
			delete(g.sessionAuthorities, id)
		}
	}
	if len(g.sessionAuthorities) >= sessionAuthorityLimit {
		return fail("session_capacity")
	}
	if g.sessionAuthorities == nil {
		g.sessionAuthorities = make(map[string]*principalAuthority)
	}
	a := &principalAuthority{id: NewID(), actor: p.Actor, epoch: p.IdentityEpoch, authVersion: p.AuthVersion, sessionDigest: sha256.Sum256([]byte(p.Session)), created: now, expires: now.Add(SessionIdleWindow), window: SessionIdleWindow, limit: SessionLimit}
	g.sessionAuthorities[a.id] = a
	p.authority = a
	return nil
}

// Reauthentication proves the existing grant without creating or renewing one.
// Password hashing runs outside the gateway lock; live authority and book version
// are checked again afterwards so revocation during hashing cannot authorize work.
func (g *Gateway) ReauthenticateIdentity(p Principal, password string) error {
	g.mu.Lock()
	if e := g.authorizeLocked(p, false); e != nil {
		g.mu.Unlock()
		return e
	}
	if g.state.Identity == nil {
		g.mu.Unlock()
		return fail("unauthorized")
	}
	book := *g.state.Identity
	account, e := book.Resolve(p.Actor, p.AuthVersion)
	if e != nil {
		g.mu.Unlock()
		return fail("unauthorized")
	}
	version, epoch := book.Version(), book.Epoch()
	g.mu.Unlock()
	verified, ok, e := book.VerifyPassword(account.Username, password)
	if e != nil {
		if e.Error() == "password_busy" {
			return fail("password_busy")
		}
		return fail("unauthorized")
	}
	if !ok || verified.ID != p.Actor || verified.AuthVersion != p.AuthVersion {
		return fail("unauthorized")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, false); e != nil {
		return e
	}
	if g.state.Identity == nil || g.state.Identity.Version() != version || g.state.Identity.Epoch() != epoch {
		return fail("unauthorized")
	}
	return nil
}

// ManagementSession is an intentionally token-free projection of an issued
// transport session. Native authentication proofs are never listed.
type ManagementSession struct {
	ID        string    `json:"id"`
	Current   bool      `json:"current"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func (g *Gateway) activeIssuedAuthorityLocked(a *principalAuthority) bool {
	if g.closed || g.state.WriteBlocked || g.state.Identity == nil || !a.issued || !g.deviceSourceLiveLocked(a) || a.retired || !g.now().Before(a.expires) || a.epoch != g.state.Identity.Epoch() {
		return false
	}
	_, e := g.state.Identity.Resolve(a.actor, a.authVersion)
	return e == nil
}

// Issuance and replacement are atomic. Replacements come only from the native
// transport's validated cookie/intent cleanup; no HTTP caller supplies them.
// Failed admission cannot evict an existing session or consume its new grant.
func (g *Gateway) IssueManagementSession(p Principal, replacements ...Principal) (ManagementSession, error) {
	return g.issueManagementSession(p, false, replacements)
}

// IssueRememberedManagementSession is IssueManagementSession for a browser that
// asked to stay signed in: the session then lasts thirty days from sign-in.
func (g *Gateway) IssueRememberedManagementSession(p Principal, replacements ...Principal) (ManagementSession, error) {
	return g.issueManagementSession(p, true, replacements)
}

func (g *Gateway) issueManagementSession(p Principal, remembered bool, replacements []Principal) (ManagementSession, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, false); e != nil {
		return ManagementSession{}, e
	}
	if g.state.Identity == nil || p.authority.issued {
		return ManagementSession{}, fail("unauthorized")
	}
	replace := map[*principalAuthority]bool{}
	for _, old := range replacements {
		if g.matchesAuthorityLocked(old) && old.authority != p.authority {
			replace[old.authority] = true
		}
	}
	count := 0
	for _, a := range g.sessionAuthorities {
		if g.activeIssuedAuthorityLocked(a) && !replace[a] {
			count++
		}
	}
	if count >= 32 {
		return ManagementSession{}, fail("session_capacity")
	}
	label := NewID()
	for old := range replace {
		old.retired = true
	}
	g.invalidateFileAccessLocked()
	p.authority.issued = true
	p.authority.label = label
	if remembered {
		p.authority.window, p.authority.limit = RememberedSessionLimit, RememberedSessionLimit
	}
	p.authority.touch(g.now())
	return managementSession(p.authority, p.authority), nil
}

// RenewManagementSession records a request on a live signed-in session: its
// idle deadline moves forward with the request, within the limit.
func (g *Gateway) RenewManagementSession(p Principal) (ManagementSession, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, false); e != nil {
		return ManagementSession{}, e
	}
	if p.authority == nil || !p.authority.issued {
		return ManagementSession{}, fail("unauthorized")
	}
	p.authority.touch(g.now())
	return managementSession(p.authority, p.authority), nil
}
func managementSession(a, current *principalAuthority) ManagementSession {
	return ManagementSession{ID: a.label, Current: a == current, CreatedAt: a.created, ExpiresAt: a.expires}
}
func (g *Gateway) managementSessionsLocked(p Principal, target string) []ManagementSession {
	out := []ManagementSession{}
	for _, a := range g.sessionAuthorities {
		if a.actor == target && g.activeIssuedAuthorityLocked(a) {
			out = append(out, managementSession(a, p.authority))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}
