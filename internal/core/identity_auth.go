package core

import (
	"happy.local/happy/internal/identity"
	"strings"
)

type IdentityProfile struct {
	Kind, Username, DisplayName, Role string
	Scoped                            bool
}

// AuthenticationMode is "setup" until the first owner exists, then
// "local-account"; "recovery" means identity is unreadable or read-only.
func (g *Gateway) AuthenticationMode() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || (g.state.Identity == nil && g.identityRequired) || (g.state.Identity != nil && g.state.WriteBlocked) {
		return "recovery"
	}
	if g.state.Identity != nil {
		return "local-account"
	}
	return "setup"
}

func (g *Gateway) AuthenticateIdentity(username, password, sessionID string) (Principal, error) {
	return g.authenticateIdentity(sessionID, func(book identity.Book) (identity.Account, bool, error) {
		return book.VerifyPassword(username, password)
	})
}

// The verifier callback is private dependency injection for deterministic tests of
// the post-derivation authority boundary; no API/config can replace it.
func (g *Gateway) authenticateIdentity(sessionID string, verify func(identity.Book) (identity.Account, bool, error)) (Principal, error) {
	if len(sessionID) > 256 || strings.TrimSpace(sessionID) == "" {
		return Principal{}, fail("unauthorized")
	}
	g.mu.Lock()
	if g.closed || g.state.Identity == nil || g.state.WriteBlocked {
		g.mu.Unlock()
		return Principal{}, fail("unauthorized")
	}
	book := *g.state.Identity
	version := book.Version()
	epoch := book.Epoch()
	g.mu.Unlock()
	a, ok, e := verify(book)
	if e != nil {
		if e.Error() == "password_busy" {
			return Principal{}, fail("password_busy")
		}
		return Principal{}, fail("unauthorized")
	}
	if !ok {
		return Principal{}, fail("unauthorized")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.state.Identity == nil || g.state.WriteBlocked || g.state.Identity.Version() != version || g.state.Identity.Epoch() != epoch {
		return Principal{}, fail("unauthorized")
	}
	current, e := g.state.Identity.Resolve(a.ID, a.AuthVersion)
	if e != nil {
		return Principal{}, fail("unauthorized")
	}
	p := Principal{Actor: current.ID, Session: sessionID, Role: current.Role, Scoped: current.Scoped, ServiceNames: map[string]bool{}, AuthVersion: current.AuthVersion, IdentityEpoch: epoch}
	for _, name := range current.ServiceNames {
		p.ServiceNames[name] = true
	}
	if e = g.mintAuthorityLocked(&p); e != nil {
		return Principal{}, e
	}
	if e = g.authorizeLocked(p, false); e != nil {
		return Principal{}, e
	}
	p.authority.source = authoritySourceLocalPassword
	return p, nil
}

func (g *Gateway) CurrentIdentity(p Principal) (IdentityProfile, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return IdentityProfile{}, fail("unauthorized")
	}
	if e := g.authorizeLocked(p, false); e != nil {
		return IdentityProfile{}, e
	}
	if g.state.Identity == nil {
		return IdentityProfile{Kind: "setup", Username: p.Actor, DisplayName: p.Actor, Role: p.Role, Scoped: p.Scoped}, nil
	}
	a, e := g.state.Identity.Resolve(p.Actor, p.AuthVersion)
	if e != nil {
		return IdentityProfile{}, fail("unauthorized")
	}
	return IdentityProfile{Kind: "local-account", Username: a.Username, DisplayName: a.DisplayName, Role: a.Role, Scoped: a.Scoped}, nil
}
