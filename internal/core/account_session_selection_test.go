package core

import (
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/identity"
	"strings"
	"sync"
	"testing"
	"time"
)

func issuedFixture(t *testing.T, g *Gateway, session string) (Principal, ManagementSession) {
	t.Helper()
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", session)
	if e != nil {
		t.Fatal(e)
	}
	info, e := g.IssueManagementSession(p)
	if e != nil {
		t.Fatal(e)
	}
	return p, info
}
func TestSelectiveSingleCommitsExactScopeAndKeepsUnselectedSession(t *testing.T) {
	g, p := profileGateway(t)
	self, e := g.IssueManagementSession(p)
	if e != nil {
		t.Fatal(e)
	}
	other, chosen := issuedFixture(t, g, "synthetic-single-other")
	survivor, _ := issuedFixture(t, g, "synthetic-single-survivor")
	plan, e := g.PreviewSelectiveSessions(p, SessionRevokeDraft{TargetID: p.Actor, Mode: "one", SessionID: chosen.ID}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if plan.Operation != selectedSelfSessionsOperation || plan.SessionSelection == nil || plan.SessionSelection.ActorSelected || len(plan.SessionSelection.IDs) != 1 || plan.SessionSelection.IDs[0] != chosen.ID {
		t.Fatal("wrong selective review")
	}
	before, _ := json.Marshal(g.state.Identity.Accounts())
	if e = g.CheckPrincipal(other); e != nil {
		t.Fatal("preview revoked selected session")
	}
	// An unrelated new login is not in a one-session approval's scope.
	newLogin, _ := issuedFixture(t, g, "synthetic-new-unselected")
	job, e := g.ExecuteAccountChange(p, plan.ID, "selected-exact-single")
	if e != nil || job.Status != "succeeded" {
		t.Fatal(e)
	}
	after, _ := json.Marshal(g.state.Identity.Accounts())
	if string(before) != string(after) || g.state.Identity.Version() != plan.IdentityVersion+1 {
		t.Fatal("selective changed account record")
	}
	if g.CheckPrincipal(other) == nil {
		t.Fatal("selected session survived")
	}
	for _, live := range []Principal{p, survivor, newLogin} {
		if e = g.CheckPrincipal(live); e != nil {
			t.Fatal("unselected ended", e)
		}
	}
	if job.SessionSelection == nil || job.SessionSelection.IDs[0] != chosen.ID || job.SessionSelection.ActorSelected {
		t.Fatal("scope receipt missing")
	}
	raw, _ := json.Marshal(g.state)
	for _, secret := range []string{p.Session, other.Session, p.authority.id, other.authority.id} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("persisted secret reference")
		}
	}
	state, e := g.ReadSessionSubject(p, "")
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, entry := range state.Sessions {
		if entry.ID == self.ID && entry.Current {
			found = true
		}
		if entry.ID == chosen.ID {
			t.Fatal("revoked entry listed")
		}
	}
	if !found {
		t.Fatal("current not preserved")
	}
	replay, e := g.ExecuteAccountChange(p, plan.ID, "selected-exact-single")
	if e != nil || replay.ID != job.ID {
		t.Fatal("idempotent receipt", e)
	}
	if _, e = g.ExecuteAccountChange(p, plan.ID, "selected-another-key"); e == nil {
		t.Fatal("spent selection reused")
	}
}

func TestSelectiveOthersRequiresExactReviewedMembershipAndPreservesCurrent(t *testing.T) {
	for _, kind := range []string{"unchanged", "new", "retired", "expired"} {
		t.Run(kind, func(t *testing.T) {
			g, p := profileGateway(t)
			if _, e := g.IssueManagementSession(p); e != nil {
				t.Fatal(e)
			}
			first, _ := issuedFixture(t, g, "synthetic-other-first")
			second, _ := issuedFixture(t, g, "synthetic-other-second")
			plan, e := g.PreviewSelectiveSessions(p, SessionRevokeDraft{TargetID: p.Actor, Mode: "others"}, "synthetic persistent identity fixture")
			if e != nil {
				t.Fatal(e)
			}
			if plan.SessionSelection.ActorSelected || len(plan.SessionSelection.IDs) != 2 {
				t.Fatal("other-only broadened scope")
			}
			switch kind {
			case "new":
				issuedFixture(t, g, "synthetic-after-review")
			case "retired":
				g.RevokeAccountSession(first)
			case "expired":
				now := first.authority.expires
				g.now = func() time.Time { return now }
			}
			job, e := g.ExecuteAccountChange(p, plan.ID, "selected-others-"+kind)
			if kind != "unchanged" {
				if e == nil || len(g.state.Jobs) != 0 {
					t.Fatal("changed membership committed", e)
				}
				return
			}
			if e != nil || job.Status != "succeeded" || g.CheckPrincipal(p) != nil {
				t.Fatal("current not retained", e)
			}
			if g.CheckPrincipal(first) == nil || g.CheckPrincipal(second) == nil {
				t.Fatal("other survived")
			}
			fresh, _ := issuedFixture(t, g, "synthetic-future-login")
			if g.CheckPrincipal(fresh) != nil {
				t.Fatal("postcommit login denied")
			}
		})
	}
}

func TestSelectiveScopeRejectsInvalidForeignEmptyAndWrongReauth(t *testing.T) {
	g, p, target := accessGateway(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	for _, d := range []SessionRevokeDraft{{TargetID: p.Actor, Mode: "others"}, {TargetID: target.ID, Mode: "others"}, {TargetID: p.Actor, Mode: "one", SessionID: strings.Repeat("f", 48)}, {TargetID: p.Actor, Mode: "all"}, {TargetID: p.Actor, Mode: "others", SessionID: strings.Repeat("a", 48)}, {TargetID: "", Mode: "others"}} {
		if _, e := g.PreviewSelectiveSessions(p, d, "synthetic persistent identity fixture"); e == nil {
			t.Fatal("invalid selection accepted", d.Mode)
		}
	}
	_, chosen := issuedFixture(t, g, "synthetic-reauth-choice")
	if _, e := g.PreviewSelectiveSessions(p, SessionRevokeDraft{TargetID: p.Actor, Mode: "one", SessionID: chosen.ID}, "wrong synthetic"); e == nil || e.Error() != "reauth_failed" {
		t.Fatal("missing reauth", e)
	}
	if e := g.applyIdentity(p.Actor, g.state.Identity.Version(), identity.Change{Operation: "update", TargetID: target.ID, Account: identity.Account{Username: target.Username, DisplayName: target.DisplayName, Role: "viewer"}}); e != nil {
		t.Fatal(e)
	}
	reader, e := g.AuthenticateIdentity(target.Username, "synthetic persistent identity fixture", "synthetic-scoped-reader")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(reader); e != nil {
		t.Fatal(e)
	}
	if _, e = g.PreviewSelectiveSessions(reader, SessionRevokeDraft{TargetID: p.Actor, Mode: "one", SessionID: chosen.ID}, "synthetic persistent identity fixture"); e == nil {
		t.Fatal("foreign session writable")
	}
}

func TestSelectiveCurrentAndReceiptCopiesNeverRetireFreshSessionOnReplay(t *testing.T) {
	g, p := profileGateway(t)
	self, e := g.IssueManagementSession(p)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.PreviewSelectiveSessions(p, SessionRevokeDraft{TargetID: p.Actor, Mode: "one", SessionID: self.ID}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if !plan.SessionSelection.ActorSelected {
		t.Fatal("current impact omitted")
	}
	plan.SessionSelection.IDs[0] = "modified review DTO"
	job, e := g.ExecuteAccountChange(p, plan.ID, "selected-current")
	if e != nil {
		t.Fatal(e)
	}
	if g.CheckPrincipal(p) == nil {
		t.Fatal("current survived explicit selection")
	}
	if job.SessionSelection.IDs[0] != self.ID {
		t.Fatal("public plan aliased private capture")
	}
	job.SessionSelection.IDs[0] = "modified receipt DTO"
	fresh, _ := issuedFixture(t, g, "synthetic-post-current")
	replay, e := g.ExecuteAccountChange(fresh, plan.ID, "selected-current")
	if e != nil || replay.SessionSelection.IDs[0] != self.ID {
		t.Fatal("receipt aliased", e)
	}
	replay.SessionSelection.IDs[0] = "modified replay DTO"
	state, e := g.ReadSessionSubject(fresh, "")
	if e != nil || len(state.Jobs) != 1 || state.Jobs[0].SessionSelection.IDs[0] != self.ID {
		t.Fatal("history scope damaged", e)
	}
	state.Jobs[0].SessionSelection.IDs[0] = "modified read DTO"
	if e = g.CheckPrincipal(fresh); e != nil {
		t.Fatal("old receipt revoked fresh session", e)
	}
	again, e := g.ReadSessionSubject(fresh, "")
	if e != nil || again.Jobs[0].SessionSelection.IDs[0] != self.ID {
		t.Fatal("history aliases receipt", e)
	}
}

func TestSelectiveUnknownSaveFencesAllAndReopenNeverReplaysRetirement(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(fmt.Sprint(after), func(t *testing.T) {
			g, p := profileGateway(t)
			if _, e := g.IssueManagementSession(p); e != nil {
				t.Fatal(e)
			}
			selected, info := issuedFixture(t, g, "synthetic-unknown-selected")
			plan, e := g.PreviewSelectiveSessions(p, SessionRevokeDraft{TargetID: p.Actor, Mode: "one", SessionID: info.ID}, "synthetic persistent identity fixture")
			if e != nil {
				t.Fatal(e)
			}
			g.writer = &failingWriter{path: g.path, at: 1, after: after}
			if _, e = g.ExecuteAccountChange(p, plan.ID, "selective-unknown-save"); e == nil || e.Error() != "outcome_unknown" {
				t.Fatal(e)
			}
			if g.CheckPrincipal(p) == nil || g.CheckPrincipal(selected) == nil {
				t.Fatal("unknown failure not fenced")
			}
			path := g.path
			g.Close()
			reopened, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			defer reopened.Close()
			fresh, session := issuedFixture(t, reopened, "synthetic-reopened-selected")
			job, e := reopened.ExecuteAccountChange(fresh, plan.ID, "selective-unknown-save")
			if after && (e != nil || job.SessionSelection == nil || job.SessionSelection.IDs[0] != info.ID) {
				t.Fatal("durable receipt absent", e)
			}
			if !after && (e == nil || e.Error() != "plan_missing") {
				t.Fatal("fabricated precommit receipt", e)
			}
			if e = reopened.CheckPrincipal(fresh); e != nil {
				t.Fatal("receipt replay retired new authority", e)
			}
			state, e := reopened.ReadSessionSubject(fresh, "")
			if e != nil || len(state.Sessions) != 1 || state.Sessions[0].ID != session.ID {
				t.Fatal("fresh context damaged", e)
			}
		})
	}
}

func TestSelectiveCancelExpiryConflictAndConcurrentExecution(t *testing.T) {
	for _, kind := range []string{"cancel", "expiry", "identity-version", "config-version", "concurrent"} {
		t.Run(kind, func(t *testing.T) {
			g, p := profileGateway(t)
			if _, e := g.IssueManagementSession(p); e != nil {
				t.Fatal(e)
			}
			other, chosen := issuedFixture(t, g, "synthetic-control-selected")
			plan, e := g.PreviewSelectiveSessions(p, SessionRevokeDraft{TargetID: p.Actor, Mode: "one", SessionID: chosen.ID}, "synthetic persistent identity fixture")
			if e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "cancel":
				if e = g.CancelAccountChange(p, plan.ID); e != nil {
					t.Fatal(e)
				}
			case "expiry":
				now := plan.Expires
				g.now = func() time.Time { return now }
			case "identity-version":
				book, e := g.state.Identity.ApplyProfile(p.Actor, plan.IdentityVersion, "Synthetic changed profile")
				if e != nil {
					t.Fatal(e)
				}
				g.state.Identity = &book
			case "config-version":
				g.state.Version++
			}
			if kind != "concurrent" {
				if _, e = g.ExecuteAccountChange(p, plan.ID, "selective-control"); e == nil {
					t.Fatal("invalidated plan accepted")
				}
				if len(g.state.Jobs) != 0 || g.CheckPrincipal(other) != nil {
					t.Fatal("failed selection had effects")
				}
				return
			}
			var wg sync.WaitGroup
			results := make(chan error, 2)
			for i := 0; i < 2; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					_, e := g.ExecuteAccountChange(p, plan.ID, fmt.Sprintf("selective-concurrent-%d", i))
					results <- e
				}(i)
			}
			wg.Wait()
			close(results)
			success := 0
			for e := range results {
				if e == nil {
					success++
				}
			}
			if success != 1 || len(g.state.Jobs) != 1 || g.CheckPrincipal(other) == nil || g.CheckPrincipal(p) != nil {
				t.Fatal("concurrent selection effects", success)
			}
		})
	}
}

func TestSelectiveMembershipIsRecheckedAfterPasswordVerification(t *testing.T) {
	for _, mode := range []string{"one", "others"} {
		t.Run(mode, func(t *testing.T) {
			g, p := profileGateway(t)
			if _, e := g.IssueManagementSession(p); e != nil {
				t.Fatal(e)
			}
			_, chosen := issuedFixture(t, g, "synthetic-post-hash-selected")
			d := SessionRevokeDraft{TargetID: p.Actor, Mode: mode}
			if mode == "one" {
				d.SessionID = chosen.ID
			}
			plan, e := g.previewSelectiveSessionsWithReauth(p, d, "synthetic persistent identity fixture", func(p Principal, password string) error {
				if e := g.ReauthenticateIdentity(p, password); e != nil {
					return e
				}
				issuedFixture(t, g, "synthetic-during-password-completion")
				return nil
			})
			if mode == "others" {
				if e == nil || e.Error() != "session_selection_conflict" || len(g.accountPlans) != 0 {
					t.Fatal("changed other-set retained approval", e)
				}
				return
			}
			if e != nil || plan.SessionSelection.IDs[0] != chosen.ID {
				t.Fatal("one broadened or rejected unrelated membership", e)
			}
		})
	}
}

func TestSelectiveReviewDeadlineClipsToActorAndSelectedExpiry(t *testing.T) {
	g, p := profileGateway(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	_, chosen := issuedFixture(t, g, "synthetic-expiry-selection")
	now := p.authority.expires.Add(-time.Minute)
	g.now = func() time.Time { return now }
	plan, e := g.PreviewSelectiveSessions(p, SessionRevokeDraft{TargetID: p.Actor, Mode: "one", SessionID: chosen.ID}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if !plan.Expires.Equal(p.authority.expires) {
		t.Fatal("review outlives authorizing session")
	}
}
