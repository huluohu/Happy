package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/identity"
	"unicode/utf8"
)

// passwordResetOperation is the history receipt of a password changed from
// the machine's custody, the same kind of change as a self-service one.
const passwordResetOperation = passwordAccountOperation

// ResetAccountPasswordByCustody changes one member's password on behalf of
// whoever holds the machine, through the admin socket, and returns the member
// whose password was changed. Without a name it is the only member; with
// several it refuses to guess. The new verifier is derived outside the state
// lock, the change is committed under it, and the member's live sessions end
// with the bumped auth version.
func (g *Gateway) ResetAccountPasswordByCustody(username, newPassword string) (identity.Account, error) {
	target, actorID, bookVersion, fingerprint, err := g.custodyResetPlan(username)
	if err != nil {
		return identity.Account{}, err
	}
	verifier, e := g.accountPolicy.PasswordsFor(target.Username, target.DisplayName).Hash(newPassword)
	if e != nil {
		switch e.Error() {
		case "password_invalid", "password_blocked", "password_busy", "password_policy_unavailable", "password_entropy_failed":
			return identity.Account{}, fail(e.Error())
		}
		return identity.Account{}, fail("password_invalid")
	}
	return target, g.commitCustodyReset(target, actorID, bookVersion, fingerprint, verifier)
}

// custodyResetPlan reads what the change will rest on, and refuses what it
// must not do. It holds the lock only to read. An empty name is the sole
// member of an instance with exactly one; it never guesses among several.
func (g *Gateway) custodyResetPlan(username string) (identity.Account, string, uint64, string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return identity.Account{}, "", 0, "", fail("closed")
	}
	if g.state.Identity == nil {
		return identity.Account{}, "", 0, "", fail("identity_uninitialized")
	}
	if g.state.WriteBlocked {
		return identity.Account{}, "", 0, "", fail("recovery_required")
	}
	var candidates []identity.Account
	for _, a := range g.state.Identity.Accounts() {
		if a.Deleted {
			continue
		}
		if username == "" || (utf8.RuneCountInString(username) <= 48 && a.Username == username) {
			candidates = append(candidates, a)
		}
	}
	if len(candidates) != 1 {
		return identity.Account{}, "", 0, "", fail("identity_invalid")
	}
	target := candidates[0]
	// The change is made as the member's own credentials would be: by one
	// active, unscoped owner of this identity book.
	actorID := ""
	for _, a := range g.state.Identity.Accounts() {
		if a.Role == "owner" && !a.Scoped && !a.Disabled && !a.Deleted {
			actorID = a.ID
			break
		}
	}
	if actorID == "" {
		return identity.Account{}, "", 0, "", fail("identity_invalid")
	}
	return target, actorID, g.state.Identity.Version(), g.accountPolicy.Info().Fingerprint, nil
}

// commitCustodyReset applies the change under the lock, with everything the
// plan rested on still true, and ends the member's live sessions.
func (g *Gateway) commitCustodyReset(target identity.Account, actorID string, bookVersion uint64, fingerprint string, verifier identity.Verifier) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return fail("closed")
	}
	if g.state.Identity == nil {
		return fail("identity_uninitialized")
	}
	if g.state.WriteBlocked {
		return fail("recovery_required")
	}
	if g.state.Identity.Version() != bookVersion || g.accountPolicy.Info().Fingerprint != fingerprint {
		return fail("identity_conflict")
	}
	// The update carries the member's own fields again, only the verifier
	// differing; the book bumps revision and auth version itself.
	after := target
	after.ID = ""
	after.Revision = 0
	after.AuthVersion = 0
	after.Deleted = false
	change := identity.Change{Operation: "update", TargetID: target.ID, Account: after, Verifier: verifier}
	book, e := g.state.Identity.Apply(actorID, bookVersion, change)
	if e != nil {
		return fail(e.Error())
	}
	raw, _ := json.Marshal(struct{ ID, Username string }{target.ID, target.Username})
	digest := sha256.Sum256(raw)
	at := g.now()
	job := Job{ID: NewID(), PlanID: NewID(), Actor: actorID, Operation: passwordResetOperation, Digest: hex.EncodeToString(digest[:]), Status: "succeeded", Version: g.state.Version, At: at}
	next := clone(g.state)
	next.Identity = &book
	next.Jobs = append(next.Jobs, job)
	next.Audit = append(next.Audit, Audit{JobID: job.ID, Actor: job.Actor, Action: job.Operation, Digest: job.Digest, Status: job.Status, At: at})
	if len(next.Jobs) > 10000 || len(next.Audit) > 20000 {
		return fail("capacity")
	}
	if e := stateCapacity(next); e != nil {
		return e
	}
	if e := g.writer.Save(next); e != nil {
		g.state = next
		g.state.WriteBlocked = true
		g.invalidateFileAccessLocked()
		g.refreshBusinessAuthLocked()
		g.cancelAllBackendPreflightsLocked()
		g.quarantineSTUNLocked()
		return fail("outcome_unknown")
	}
	g.state = next
	// The member's sessions end with the reset, not on their next request.
	for _, authority := range g.sessionAuthorities {
		if authority.actor == target.ID {
			authority.retired = true
		}
	}
	g.invalidateFileAccessLocked()
	g.refreshBusinessAuthLocked()
	g.cancelInvalidBackendPreflightsLocked()
	return nil
}
