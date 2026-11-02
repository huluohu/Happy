package core

import (
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/identity"
	"strings"
	"sync"
	"testing"
)

func TestAccountSessionsSelfViewerAndOwnerRevocation(t *testing.T) {
	g, p, target := accessGateway(t)
	access, e := g.PreviewAccountChange(p, AccountDraft{Operation: "access", TargetID: target.ID, Role: "viewer"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(p, access.ID, "session-make-viewer"); e != nil {
		t.Fatal(e)
	}
	reader, e := g.AuthenticateIdentity(target.Username, "synthetic persistent identity fixture", "session-reader")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ReadSessionSubject(reader, p.Actor); e == nil {
		t.Fatal("viewer enumerated foreign sessions")
	}
	pending, e := g.PreviewAccountChange(reader, AccountDraft{Operation: "profile", DisplayName: "Obsolete draft"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	draft := AccountDraft{Operation: "sessions", TargetID: target.ID}
	plan, e := g.PreviewAccountChange(reader, draft, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal("self revoke preview", e)
	}
	if plan.Operation != "identity.sessions.self" {
		t.Fatal("self operation", plan.Operation)
	}
	if _, e = g.ExecuteAccountChange(reader, plan.ID, "self-revoke-key"); e != nil {
		t.Fatal(e)
	}
	if g.CheckPrincipal(reader) == nil {
		t.Fatal("revoked self session")
	}
	if _, e = g.ExecuteAccountChange(reader, pending.ID, "stale-profile-after-revoke"); e == nil {
		t.Fatal("old approval survived")
	}
	fresh, e := g.AuthenticateIdentity(target.Username, "synthetic persistent identity fixture", "fresh-session-reader")
	if e != nil {
		t.Fatal(e)
	}
	replay, e := g.ExecuteAccountChange(fresh, plan.ID, "self-revoke-key")
	if e != nil || replay.Operation != plan.Operation {
		t.Fatal("self receipt not reconcilable", e)
	}
	state, e := g.PublicState(fresh)
	raw, _ := json.Marshal(state)
	if e != nil || !strings.Contains(string(raw), "identity.sessions.self") {
		t.Fatal("own receipt missing", e)
	}
	if _, e = g.PreviewAccountChange(fresh, AccountDraft{Operation: "sessions", TargetID: p.Actor}, "synthetic persistent identity fixture"); e == nil {
		t.Fatal("viewer revoked owner")
	}
	admin, e := g.PreviewAccountChange(p, draft, "synthetic persistent identity fixture")
	if e != nil || admin.Operation != "identity.sessions.admin" {
		t.Fatal("owner revoke", e)
	}
	if _, e = g.ExecuteAccountChange(p, admin.ID, "admin-revoke-reader"); e != nil {
		t.Fatal(e)
	}
	if g.CheckPrincipal(fresh) == nil {
		t.Fatal("admin failed revoke reader")
	}
}
func TestAccountSessionRevokeUnknownAndRestart(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(fmt.Sprint(after), func(t *testing.T) {
			g, p, target := accessGateway(t)
			plan, e := g.PreviewAccountChange(p, AccountDraft{Operation: "sessions", TargetID: target.ID}, "synthetic persistent identity fixture")
			if e != nil {
				t.Fatal(e)
			}
			g.writer = &failingWriter{path: g.path, at: 1, after: after}
			if _, e = g.ExecuteAccountChange(p, plan.ID, "session-unknown"); e == nil || e.Error() != "outcome_unknown" {
				t.Fatal(e)
			}
			path := g.path
			g.Close()
			reopened, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			defer reopened.Close()
			fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "session-reopened")
			if e != nil {
				t.Fatal(e)
			}
			_, e = reopened.ExecuteAccountChange(fresh, plan.ID, "session-unknown")
			if after && e != nil || !after && (e == nil || e.Error() != "plan_missing") {
				t.Fatal("replayed unknown revoke", e)
			}
		})
	}
}

func TestConcurrentSessionRevocationsCommitExactlyOnce(t *testing.T) {
	g, p, target := accessGateway(t)
	a, e := g.PreviewAccountChange(p, AccountDraft{Operation: "sessions", TargetID: target.ID}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	b, e := g.PreviewAccountChange(p, AccountDraft{Operation: "sessions", TargetID: target.ID}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i, id := range []string{a.ID, b.ID} {
		wg.Add(1)
		go func(i int, id string) {
			defer wg.Done()
			_, e := g.ExecuteAccountChange(p, id, fmt.Sprintf("concurrent-revoke-%d", i))
			errs <- e
		}(i, id)
	}
	wg.Wait()
	close(errs)
	wins := 0
	for e := range errs {
		if e == nil {
			wins++
		}
	}
	if wins != 1 {
		t.Fatal("concurrent revocation commits", wins)
	}
	info, e := g.ReadSessionSubject(p, target.ID)
	if e != nil || info.Account.AuthVersion != target.AuthVersion+1 {
		t.Fatal("repeated authority advance", e)
	}
}

func TestSessionAdminReceiptUnavailableAfterOwnerDemotion(t *testing.T) {
	g, p, target := accessGateway(t)
	plan, e := g.PreviewAccountChange(p, AccountDraft{Operation: "sessions", TargetID: target.ID}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(p, plan.ID, "admin-original-receipt"); e != nil {
		t.Fatal(e)
	}
	second, e := g.AuthenticateIdentity(target.Username, "synthetic persistent identity fixture", "session-other-owner-fresh")
	if e != nil {
		t.Fatal(e)
	}
	demote, e := g.PreviewAccountChange(second, AccountDraft{Operation: "access", TargetID: p.Actor, Role: "viewer"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(second, demote.ID, "demote-admin-actor"); e != nil {
		t.Fatal(e)
	}
	reduced, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "session-reduced-actor")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(reduced, plan.ID, "admin-original-receipt"); e == nil || e.Error() != "forbidden" {
		t.Fatal("reduced admin replay", e)
	}
	subject, e := g.ReadSessionSubject(reduced, "")
	if e != nil || len(subject.Jobs) != 0 {
		t.Fatal("reduced actor read admin session receipts", e)
	}
	state, e := g.PublicState(reduced)
	raw, _ := json.Marshal(state)
	if e != nil || strings.Contains(string(raw), "identity.sessions.admin") {
		t.Fatal("admin receipt leaked", e)
	}
}
func TestLoginSpanningSessionRevocationCannotEstablishAuthority(t *testing.T) {
	g, p, target := accessGateway(t)
	plan, e := g.PreviewAccountChange(p, AccountDraft{Operation: "sessions", TargetID: target.ID}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	_, e = g.authenticateIdentity("session-in-flight-login", func(book identity.Book) (identity.Account, bool, error) {
		a, ok, err := book.VerifyPassword(target.Username, "synthetic persistent identity fixture")
		if err != nil || !ok {
			t.Fatal(err)
		}
		if _, err = g.ExecuteAccountChange(p, plan.ID, "revoke-during-actual-verification"); err != nil {
			t.Fatal(err)
		}
		return a, ok, err
	})
	if e == nil || e.Error() != "unauthorized" {
		t.Fatal("stale derivation established login", e)
	}
}
