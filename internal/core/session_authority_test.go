package core

import (
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/identity"
	"strings"
	"testing"
	"time"
)

func TestEnrolledAuthorityRejectsMetadataForgeryExpiryClosureAndOtherGateway(t *testing.T) {
	for _, kind := range []string{"metadata-only", "expired", "closed", "other-gateway"} {
		t.Run(kind, func(t *testing.T) {
			g, p := profileGateway(t)
			if e := g.CheckPrincipal(p); e != nil {
				t.Fatal("positive authority control", e)
			}
			switch kind {
			case "metadata-only":
				p = Principal{Actor: p.Actor, Session: p.Session, Role: p.Role, IdentityEpoch: p.IdentityEpoch, AuthVersion: p.AuthVersion, Scoped: p.Scoped, ServiceNames: p.ServiceNames}
			case "expired":
				now := time.Now().Add(30 * time.Minute)
				g.now = func() time.Time { return now }
			case "closed":
				g.Close()
			case "other-gateway":
				path := g.path
				g.Close()
				next, e := Open(path)
				if e != nil {
					t.Fatal(e)
				}
				defer next.Close()
				g = next
			}
			if e := g.CheckPrincipal(p); e == nil {
				t.Fatal("stale or reconstructed enrolled authority accepted", kind)
			}
		})
	}
}

func TestRetiringOneAuthorityRejectsItsReadsWithoutEndingAnotherLogin(t *testing.T) {
	g, p := profileGateway(t)
	other, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "independent-existing-authority")
	if e != nil {
		t.Fatal(e)
	}
	g.RevokeAccountSession(p)
	if _, e = g.ReadProfile(p); e == nil {
		t.Fatal("retired authority can still read")
	}
	if _, e = g.ReadProfile(other); e != nil {
		t.Fatal("unselected authority was ended", e)
	}
}

func TestFreshAuthenticationWithSameSessionTextCannotUseOldAccountOrServiceApproval(t *testing.T) {
	for _, kind := range []string{"account", "service"} {
		t.Run(kind, func(t *testing.T) {
			g, p := profileGateway(t)
			id := ""
			if kind == "account" {
				plan, e := g.PreviewAccountChange(p, AccountDraft{Operation: "profile", DisplayName: "New display"}, "synthetic persistent identity fixture")
				if e != nil {
					t.Fatal(e)
				}
				id = plan.ID
			} else {
				plan, e := g.Preview(p, Spec{Name: "authority-bound", Listen: "127.0.0.1:22191", Target: "127.0.0.1:23191", Enabled: false})
				if e != nil {
					t.Fatal(e)
				}
				id = plan.ID
			}
			fresh, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", p.Session)
			if e != nil {
				t.Fatal(e)
			}
			if kind == "account" {
				_, e = g.ExecuteAccountChange(fresh, id, "new-incarnation-replay")
			} else {
				_, e = g.Execute(fresh, id, "new-incarnation-replay")
			}
			if e == nil {
				t.Fatal("fresh authority consumed an older incarnation's approval")
			}
			if len(g.state.Jobs) != 0 {
				t.Fatal("rejected incarnation changed state")
			}
			if kind == "account" {
				_, e = g.ExecuteAccountChange(p, id, "original-incarnation")
			} else {
				_, e = g.Execute(p, id, "original-incarnation")
			}
			if e != nil {
				t.Fatal("rightful original authority cannot apply", e)
			}
		})
	}
}

func TestPrincipalGenericJSONAndDirectDiagnosticsDoNotExposeSessionMaterial(t *testing.T) {
	_, p := profileGateway(t)
	raw, e := json.Marshal(p)
	if e != nil {
		t.Fatal(e)
	}
	var v map[string]any
	if json.Unmarshal(raw, &v) != nil || len(v) != 0 {
		t.Fatal("authenticated principal was serialized")
	}
	if strings.Contains(fmt.Sprintf("%+v", p), p.Session) || strings.Contains(fmt.Sprintf("%#v", p), p.Session) {
		t.Fatal("principal diagnostic exposed cookie material")
	}
}

func TestAuthorityAdmissionBoundIncludesRetiredGrantsAndPurgesExpiredOnly(t *testing.T) {
	g, p := profileGateway(t)
	now := g.now()
	g.now = func() time.Time { return now }
	account, e := g.state.Identity.Resolve(p.Actor, p.AuthVersion)
	if e != nil {
		t.Fatal(e)
	}
	auth := func() (Principal, error) {
		return g.authenticateIdentity("synthetic-reused-text", func(identity.Book) (identity.Account, bool, error) { return account, true, nil })
	}
	for i := 1; i < sessionAuthorityLimit; i++ {
		grant, e := auth()
		if e != nil {
			t.Fatal(i, e)
		}
		g.RevokeAccountSession(grant)
	}
	if _, e = auth(); e == nil || e.Error() != "session_capacity" {
		t.Fatal("unexpired retired registry overflow", e)
	}
	if e = g.CheckPrincipal(p); e != nil {
		t.Fatal("overflow evicted active authority", e)
	}
	now = now.Add(sessionAuthorityLifetime)
	if _, e = auth(); e != nil {
		t.Fatal("expired registry not purged", e)
	}
	if len(g.sessionAuthorities) != 1 {
		t.Fatal("expired grants retained")
	}
	if e = g.CheckPrincipal(p); e == nil {
		t.Fatal("purged authority accepted")
	}
}

func TestReauthenticationDoesNotMintOrRenewAuthorityAndLogoutDestroysApprovals(t *testing.T) {
	g, p := profileGateway(t)
	expires := p.authority.expires
	now := p.authority.created.Add(29 * time.Minute)
	g.now = func() time.Time { return now }
	if e := g.ReauthenticateIdentity(p, "synthetic persistent identity fixture"); e != nil {
		t.Fatal(e)
	}
	if len(g.sessionAuthorities) != 1 || !p.authority.expires.Equal(expires) {
		t.Fatal("reauth minted or renewed")
	}
	plan, e := g.Preview(p, Spec{Name: "retire-approval", Listen: "127.0.0.1:22192", Target: "127.0.0.1:23192", Enabled: false})
	if e != nil {
		t.Fatal(e)
	}
	g.RevokeAccountSession(p)
	if _, ok := g.plans[plan.ID]; ok {
		t.Fatal("logout retained service approval")
	}
	if e = g.ReauthenticateIdentity(p, "synthetic persistent identity fixture"); e == nil {
		t.Fatal("retired grant reauthenticated")
	}
}

func TestIssuedManagementSessionsAreCoreOwnedBoundedAndHaveAbsoluteDeadline(t *testing.T) {
	g, p := profileGateway(t)
	now := p.authority.created.Add(time.Minute)
	g.now = func() time.Time { return now }
	issued, e := g.IssueManagementSession(p)
	if e != nil {
		t.Fatal(e)
	}
	if len(issued.ID) != 48 || !issued.Current || !issued.CreatedAt.Equal(p.authority.created) || !issued.ExpiresAt.Equal(p.authority.expires) {
		t.Fatal("incorrect issued metadata")
	}
	if _, e = g.IssueManagementSession(p); e == nil {
		t.Fatal("same grant issued twice")
	}
	a, _ := g.state.Identity.Resolve(p.Actor, p.AuthVersion)
	auth := func() (Principal, error) {
		return g.authenticateIdentity("synthetic-extra-transport", func(identity.Book) (identity.Account, bool, error) { return a, true, nil })
	}
	for i := 1; i < 32; i++ {
		other, e := auth()
		if e != nil {
			t.Fatal(e)
		}
		if _, e = g.IssueManagementSession(other); e != nil {
			t.Fatal(i, e)
		}
	}
	unissued, e := auth()
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(unissued); e == nil || e.Error() != "session_capacity" {
		t.Fatal("issued quota", e)
	}
	state, e := g.ReadSessionSubject(p, "")
	if e != nil {
		t.Fatal(e)
	}
	if len(state.Sessions) != 32 {
		t.Fatal("unissued or missing sessions", len(state.Sessions))
	}
	current := 0
	for _, entry := range state.Sessions {
		if entry.Current {
			current++
			if entry.ID != issued.ID {
				t.Fatal("wrong current")
			}
		}
	}
	if current != 1 {
		t.Fatal("wrong current count", current)
	}
	raw, _ := json.Marshal(state)
	for _, secret := range []string{p.Session, p.authority.id, fmt.Sprintf("%x", p.authority.sessionDigest)} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("session list leaked private authority")
		}
	}
	g.RevokeAccountSession(p)
	if _, e = g.IssueManagementSession(unissued); e != nil {
		t.Fatal("retirement did not release issued quota", e)
	}
	if e = g.CheckPrincipal(unissued); e != nil {
		t.Fatal("issuance capacity damaged unissued authority", e)
	}
}

func TestManagementReplacementIsAtomicAndUnissuedProofsAreNotListed(t *testing.T) {
	g, p := profileGateway(t)
	state, e := g.ReadSessionSubject(p, "")
	if e != nil || len(state.Sessions) != 0 {
		t.Fatal("native proof listed", e)
	}
	first, e := g.IssueManagementSession(p)
	if e != nil {
		t.Fatal(e)
	}
	a, _ := g.state.Identity.Resolve(p.Actor, p.AuthVersion)
	auth := func() (Principal, error) {
		return g.authenticateIdentity("synthetic-replacement-text", func(identity.Book) (identity.Account, bool, error) { return a, true, nil })
	}
	for i := 1; i < 32; i++ {
		v, e := auth()
		if e != nil {
			t.Fatal(e)
		}
		if _, e = g.IssueManagementSession(v); e != nil {
			t.Fatal(e)
		}
	}
	fresh, e := auth()
	if e != nil {
		t.Fatal(e)
	}
	forged := p
	forged.Session = "forged replacement"
	if _, e = g.IssueManagementSession(fresh, forged); e == nil {
		t.Fatal("forged replacement freed quota")
	}
	if e = g.CheckPrincipal(p); e != nil {
		t.Fatal("failed issuance retired existing authority", e)
	}
	replaced, e := g.IssueManagementSession(fresh, p)
	if e != nil {
		t.Fatal("full-capacity replacement failed", e)
	}
	if replaced.ID == first.ID {
		t.Fatal("replacement reused public label")
	}
	if e = g.CheckPrincipal(p); e == nil {
		t.Fatal("replaced authority still live")
	}
	state, e = g.ReadSessionSubject(fresh, "")
	if e != nil || len(state.Sessions) != 32 {
		t.Fatal("replacement count", e)
	}
	for _, entry := range state.Sessions {
		if entry.ID == first.ID {
			t.Fatal("retired session listed")
		}
	}
}

func TestRetiringAuthorityReleasesItsPendingIPDBBufferWithoutDroppingAnother(t *testing.T) {
	g, p := profileGateway(t)
	other, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "synthetic-other-buffer-owner")
	if e != nil {
		t.Fatal(e)
	}
	raw := syntheticXDB(4, "TEST|Project-authored session cleanup")
	retained, e := g.PreviewIPDatabase(other, "retained-import", "Synthetic", "CC0 project fixture", raw)
	if e != nil {
		t.Fatal(e)
	}
	removed, e := g.PreviewIPDatabase(p, "retired-import", "Synthetic", "CC0 project fixture", raw)
	if e != nil {
		t.Fatal(e)
	}
	if len(g.ipdbPlans) != 2 {
		t.Fatal("fixture missing admitted buffers")
	}
	g.RevokeAccountSession(p)
	if _, ok := g.plans[removed.ID]; ok {
		t.Fatal("retired authority retained approval")
	}
	if _, ok := g.ipdbPlans[removed.ID]; ok {
		t.Fatal("retired authority orphaned IPDB buffer and its memory quota")
	}
	if _, ok := g.ipdbPlans[retained.ID]; !ok {
		t.Fatal("another authority lost its pending import")
	}
	if _, ok := g.plans[retained.ID]; !ok {
		t.Fatal("another authority lost its approval")
	}
	now := retained.Expires.Add(time.Second)
	g.now = func() time.Time { return now }
	if _, e = g.PreviewIPDatabase(other, "fresh-import", "Synthetic", "CC0 project fixture", raw); e != nil {
		t.Fatal("fresh admission failed", e)
	}
	if len(g.ipdbPlans) != 1 {
		t.Fatal("expired or orphan buffers still consume admission")
	}
}
