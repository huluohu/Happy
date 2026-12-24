package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/identity"
	"strings"
)

// SetupDraft is the first owner as typed on the setup page.
type SetupDraft struct{ Username, DisplayName string }

// setupOperation is the history receipt of the first owner's creation.
const setupOperation = "identity.setup"

// InitializeIdentity creates the first owner and enrolls this instance in
// place: the running process keeps serving and setup closes for good.
// Services are left as they are, because the owner is watching the instance
// while this runs, unlike the command-line initialization of a stopped one.
//
// A deployment that mounts a user-files directory beside the application
// (SetupMediaRoot) gets it as the owner's folder library. An error beside a
// non-zero Account means the owner exists and only the library is missing.
func (g *Gateway) InitializeIdentity(d SetupDraft, password string) (identity.Account, error) {
	displayName := strings.TrimSpace(d.DisplayName)
	if displayName == "" {
		displayName = d.Username
	}
	account := identity.Account{Username: d.Username, DisplayName: displayName, Role: "owner", ServiceNames: []string{}}
	if !identity.ValidNewAccount(account) {
		return identity.Account{}, fail("identity_invalid")
	}
	// Derivation is slow, so it runs before the state lock is taken.
	verifier, e := g.accountPolicy.PasswordsFor(account.Username, account.DisplayName).Hash(password)
	if e != nil {
		return identity.Account{}, fail(e.Error())
	}
	book, e := identity.NewBook(account, verifier)
	if e != nil {
		return identity.Account{}, fail("identity_invalid")
	}
	owner := book.Accounts()[0]
	epoch, e := g.commitIdentity(owner, &book)
	if e != nil {
		return identity.Account{}, e
	}
	if g.setupMediaRoot == "" {
		return owner, nil
	}
	return owner, g.enrollSetupMedia(owner, epoch)
}

// commitIdentity writes the first owner under the state lock and returns the
// identity epoch the owner's library will be bound to.
func (g *Gateway) commitIdentity(owner identity.Account, book *identity.Book) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case g.closed:
		return "", fail("closed")
	case g.state.Identity != nil:
		return "", fail("identity_initialized")
	case g.state.WriteBlocked:
		return "", fail("recovery_required")
	}
	next := clone(g.state)
	if next.Schema < 3 {
		next.Schema = 3
	}
	next.Identity = book
	// The digest covers the public fields only, never the password.
	raw, _ := json.Marshal(struct{ ID, Username, DisplayName string }{owner.ID, owner.Username, owner.DisplayName})
	digest := sha256.Sum256(raw)
	at := g.now()
	job := Job{ID: NewID(), PlanID: NewID(), Actor: owner.ID, Operation: setupOperation, Digest: hex.EncodeToString(digest[:]), Status: "succeeded", Version: next.Version, At: at}
	next.Jobs = append(next.Jobs, job)
	next.Audit = append(next.Audit, Audit{JobID: job.ID, Actor: job.Actor, Action: job.Operation, Digest: job.Digest, Status: job.Status, At: at})
	if len(next.Jobs) > 10000 || len(next.Audit) > 20000 {
		return "", fail("capacity")
	}
	if e := stateCapacity(next); e != nil {
		return "", e
	}
	return book.Epoch(), g.enrollLocked(next)
}
