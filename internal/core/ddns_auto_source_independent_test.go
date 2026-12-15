package core

import "testing"

func TestAutoSourceIndependentRegistryAndClose(t *testing.T) {
	g, p := autoSourceFixture(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	if e := autoSourceCheck(g, p); e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	delete(g.sessionAuthorities, p.authority.id)
	g.mu.Unlock()
	if autoSourceCheck(g, p) == nil {
		t.Fatal("removed authority accepted")
	}
	g.mu.Lock()
	g.sessionAuthorities[p.authority.id] = p.authority
	g.mu.Unlock()
	if e := autoSourceCheck(g, p); e != nil {
		t.Fatal(e)
	}
	g.Close()
	if autoSourceCheck(g, p) == nil {
		t.Fatal("close alone accepted")
	}
}
func TestAutoSourceIndependentReplacementDoesNotInherit(t *testing.T) {
	g, p := autoSourceFixture(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	q := p
	q.Session = "new-unknown-source"
	q.authority = nil
	g.mu.Lock()
	e := g.mintAuthorityLocked(&q)
	g.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(q, p); e != nil {
		t.Fatal(e)
	}
	if autoSourceCheck(g, q) == nil {
		t.Fatal("unknown replacement inherited password source")
	}
	if autoSourceCheck(g, p) == nil {
		t.Fatal("replaced password remains valid")
	}
	if _, e = g.CurrentIdentity(q); e != nil {
		t.Fatal("existing ordinary authority was changed", e)
	}
	if e = g.ReauthenticateIdentity(q, "synthetic persistent identity fixture"); e != nil {
		t.Fatal(e)
	}
	if autoSourceCheck(g, q) == nil {
		t.Fatal("password reauthentication upgrades unknown source")
	}
}
