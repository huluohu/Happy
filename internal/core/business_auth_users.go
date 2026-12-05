package core

import (
	"context"
	"fmt"
	"io"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"happy.local/happy/internal/identity"
)

// BusinessAuthUserInput is transient ingress, never configuration or inventory.
// Formatting is redacted; only the explicit stage request serializes its fields.
type BusinessAuthUserInput struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (BusinessAuthUserInput) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[redacted business credential input]")
}

type businessAuthCredential struct {
	username string
	verifier identity.Verifier
}

func validBusinessAuthUsername(username string) bool {
	if len(username) < 1 || len(username) > 64 || !utf8.ValidString(username) {
		return false
	}
	for _, c := range username {
		if c == ':' || unicode.IsControl(c) {
			return false
		}
	}
	return true
}

func (g *Gateway) StageBusinessAuthUsers(ctx context.Context, p Principal, service string, users []BusinessAuthUserInput) (BusinessAuthStage, error) {
	return g.stageBusinessAuthUsers(ctx, p, service, users, func(pw *identity.Passwords, value string) (identity.Verifier, error) { return pw.Hash(value) })
}

func (g *Gateway) stageBusinessAuthUsers(ctx context.Context, p Principal, service string, users []BusinessAuthUserInput, derive func(*identity.Passwords, string) (identity.Verifier, error)) (BusinessAuthStage, error) {
	if !namePattern.MatchString(service) || len(users) < 1 || len(users) > 8 {
		return BusinessAuthStage{}, fail("business_auth_invalid")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	owned := append([]BusinessAuthUserInput(nil), users...)
	defer clear(owned)
	seen := make(map[string]bool, len(owned))
	for _, u := range owned {
		if !validBusinessAuthUsername(u.Username) || seen[u.Username] {
			return BusinessAuthStage{}, fail("business_auth_invalid")
		}
		seen[u.Username] = true
	}
	clear(seen)
	g.mu.Lock()
	if ctx.Err() != nil {
		g.mu.Unlock()
		return BusinessAuthStage{}, fail("business_auth_cancelled")
	}
	if e := g.businessAuthOwnerLocked(p); e != nil {
		g.mu.Unlock()
		return BusinessAuthStage{}, e
	}
	g.pruneBusinessAuthStagesLocked()
	count, total := g.businessAuthStagePending[p.authority], len(g.businessAuthStages)
	for _, n := range g.businessAuthStagePending {
		total += n
	}
	for _, s := range g.businessAuthStages {
		if s.principal.authority == p.authority {
			count++
		}
	}
	if count >= 4 || total >= 64 {
		g.mu.Unlock()
		return BusinessAuthStage{}, fail("business_auth_capacity")
	}
	if g.businessAuthStagePending == nil {
		g.businessAuthStagePending = make(map[*principalAuthority]int)
	}
	g.businessAuthStagePending[p.authority]++
	version, identityVersion, policy := g.state.Version, g.state.Identity.Version(), g.accountPolicy
	g.mu.Unlock()
	reserved := true
	releaseLocked := func() {
		if !reserved {
			return
		}
		if n := g.businessAuthStagePending[p.authority]; n > 1 {
			g.businessAuthStagePending[p.authority] = n - 1
		} else {
			delete(g.businessAuthStagePending, p.authority)
		}
		reserved = false
	}
	defer func() { g.mu.Lock(); releaseLocked(); g.mu.Unlock() }()
	liveLocked := func() error {
		if ctx.Err() != nil {
			return fail("business_auth_cancelled")
		}
		if e := g.businessAuthOwnerLocked(p); e != nil {
			return e
		}
		if version != g.state.Version || identityVersion != g.state.Identity.Version() || policy != g.accountPolicy {
			return fail("business_auth_conflict")
		}
		return nil
	}
	live := func() error { g.mu.Lock(); defer g.mu.Unlock(); return liveLocked() }
	// Complete policy admission before the first expensive derivation. Neither
	// policy callbacks nor Argon2 may run while holding the gateway lock.
	for _, u := range owned {
		if e := live(); e != nil {
			return BusinessAuthStage{}, e
		}
		e := policy.PasswordsFor(u.Username, "").ValidateAdmission(u.Password)
		if liveness := live(); liveness != nil {
			return BusinessAuthStage{}, liveness
		}
		if e != nil {
			return BusinessAuthStage{}, fail(e.Error())
		}
	}
	// Password verification uses NFC. Carry only the ephemeral set of
	// account names with shared normalized values, never values or digests.
	var reused map[string]bool
	for i, account := range owned {
		secret := norm.NFC.String(account.Password)
		for _, other := range owned[:i] {
			if secret == norm.NFC.String(other.Password) {
				if reused == nil {
					reused = make(map[string]bool)
				}
				reused[account.Username], reused[other.Username] = true, true
			}
		}
	}
	candidates := make([]businessAuthCredential, 0, len(owned))
	defer func() { clear(candidates) }()
	for _, u := range owned {
		if e := live(); e != nil {
			return BusinessAuthStage{}, e
		}
		v, e := derive(policy.PasswordsFor(u.Username, ""), u.Password)
		if e != nil {
			if liveness := live(); liveness != nil {
				return BusinessAuthStage{}, liveness
			}
			return BusinessAuthStage{}, fail(e.Error())
		}
		candidates = append(candidates, businessAuthCredential{username: u.Username, verifier: v})
		// The next iteration checks liveness before any further hash; the final
		// iteration is checked by the atomic publication lock below.
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := liveLocked(); e != nil {
		return BusinessAuthStage{}, e
	}
	if g.businessAuthStages == nil {
		g.businessAuthStages = make(map[string]*businessAuthStage)
	}
	public := BusinessAuthStage{ID: NewID(), Expires: g.now().Add(2 * time.Minute)}
	g.businessAuthStages[public.ID] = &businessAuthStage{public: public, principal: p, service: service, users: candidates, reusedSecretUsers: reused, version: version, identityVersion: identityVersion}
	candidates = nil // ownership transferred to the immutable, complete stage
	releaseLocked()
	return public, nil
}
