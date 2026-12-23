package core

import (
	"testing"
	"time"
)

func TestIssuedSessionSlidesWithUseAndStopsAtItsLimit(t *testing.T) {
	g, p := profileGateway(t)
	start := p.authority.created
	now := start.Add(time.Minute)
	g.now = func() time.Time { return now }
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	slide := func(at, want time.Duration) {
		t.Helper()
		now = start.Add(at)
		issued, e := g.RenewManagementSession(p)
		if e != nil || !issued.ExpiresAt.Equal(start.Add(want)) || !issued.Current {
			t.Fatalf("at %v: expiry %v, want %v (%v)", at, issued.ExpiresAt.Sub(start), want, e)
		}
		if e = g.CheckPrincipal(p); e != nil {
			t.Fatalf("at %v: a live session was refused: %v", at, e)
		}
		listed, e := g.ReadSessionSubject(p, "")
		if e != nil || len(listed.Sessions) != 1 || !listed.Sessions[0].ExpiresAt.Equal(start.Add(want)) {
			t.Fatalf("at %v: the session list did not follow the renewal (%v)", at, e)
		}
	}
	// A request inside every idle window keeps the session alive.
	slide(29*time.Minute, 59*time.Minute)
	at := 58 * time.Minute
	slide(at, at+30*time.Minute)
	for next := at + 29*time.Minute; next <= 11*time.Hour+30*time.Minute; next += 29 * time.Minute {
		at = next
		slide(at, at+30*time.Minute)
	}
	// Still inside the window the last request opened; now the limit binds.
	slide(at+28*time.Minute, SessionLimit)
	now = start.Add(12*time.Hour + time.Second)
	if _, e := g.RenewManagementSession(p); e == nil || e.Error() != "unauthorized" {
		t.Fatal("a session outlived its limit", e)
	}
	if e := g.CheckPrincipal(p); e == nil {
		t.Fatal("a session past its limit still authorizes")
	}
}

func TestIssuedSessionEndsAfterThirtyIdleMinutes(t *testing.T) {
	g, p := profileGateway(t)
	start := p.authority.created
	now := start.Add(time.Minute)
	g.now = func() time.Time { return now }
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	now = start.Add(31*time.Minute - time.Second)
	if e := g.CheckPrincipal(p); e != nil {
		t.Fatal("the idle window did not start at sign-in", e)
	}
	now = start.Add(31*time.Minute + time.Second)
	if e := g.CheckPrincipal(p); e == nil {
		t.Fatal("an idle session stayed alive")
	}
	if _, e := g.RenewManagementSession(p); e == nil || e.Error() != "unauthorized" {
		t.Fatal("an idle session renewed itself", e)
	}
}

func TestRememberedSessionLastsThirtyDaysFromSignIn(t *testing.T) {
	g, p := profileGateway(t)
	start := p.authority.created
	now := start.Add(time.Minute)
	g.now = func() time.Time { return now }
	issued, e := g.IssueRememberedManagementSession(p)
	if e != nil || !issued.ExpiresAt.Equal(start.Add(RememberedSessionLimit)) {
		t.Fatalf("remembered expiry %v (%v)", issued.ExpiresAt.Sub(start), e)
	}
	now = start.Add(29 * 24 * time.Hour)
	if e = g.CheckPrincipal(p); e != nil {
		t.Fatal("a remembered session ended early", e)
	}
	if renewed, e := g.RenewManagementSession(p); e != nil || !renewed.ExpiresAt.Equal(start.Add(RememberedSessionLimit)) {
		t.Fatal("a remembered session moved past thirty days", e)
	}
	now = start.Add(RememberedSessionLimit + time.Second)
	if _, e = g.RenewManagementSession(p); e == nil || e.Error() != "unauthorized" {
		t.Fatal("a remembered session outlived thirty days", e)
	}
}

func TestRenewalNeedsALiveIssuedGrant(t *testing.T) {
	g, p := profileGateway(t)
	if _, e := g.RenewManagementSession(p); e == nil || e.Error() != "unauthorized" {
		t.Fatal("an unissued grant renewed", e)
	}
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	g.RevokeAccountSession(p)
	if _, e := g.RenewManagementSession(p); e == nil || e.Error() != "unauthorized" {
		t.Fatal("a retired grant renewed", e)
	}
	var bare Principal
	if _, e := g.RenewManagementSession(bare); e == nil || e.Error() != "unauthorized" {
		t.Fatal("a principal without a grant renewed", e)
	}
}
