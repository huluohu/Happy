package core

import (
	"encoding/json"
	"testing"
	"time"
)

func autoSourceFixture(t *testing.T) (*Gateway, Principal) {
	t.Helper()
	g := openTest(t)
	if err := g.installIdentity(fixtureIdentity(t)); err != nil {
		t.Fatal(err)
	}
	p, err := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "auto-source-session")
	if err != nil {
		t.Fatal(err)
	}
	return g, p
}
func autoSourceCheck(g *Gateway, p Principal) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.autoDNSPasswordOwnerLocked(p)
}
func TestAutoPasswordSourceFormalIssuance(t *testing.T) {
	g, p := autoSourceFixture(t)
	if autoSourceCheck(g, p) == nil {
		t.Fatal("unissued accepted")
	}
	if _, err := g.IssueManagementSession(p); err != nil {
		t.Fatal(err)
	}
	if err := autoSourceCheck(g, p); err != nil {
		t.Fatal("formal issued password rejected", err)
	}
	if _, err := g.CurrentIdentity(p); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(p)
	if string(raw) != "{}" {
		t.Fatal("private principal escaped")
	}
}
func TestAutoPasswordSourceSharedMintCannotUpgrade(t *testing.T) {
	g, p := autoSourceFixture(t)
	g.mu.Lock()
	q := p
	q.Session = "unknown-minted"
	q.authority = nil
	err := g.mintAuthorityLocked(&q)
	g.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = g.IssueManagementSession(q); err != nil {
		t.Fatal(err)
	}
	if autoSourceCheck(g, q) == nil {
		t.Fatal("shared mint guessed password source")
	}
	if err = g.ReauthenticateIdentity(q, "synthetic persistent identity fixture"); err != nil {
		t.Fatal(err)
	}
	if autoSourceCheck(g, q) == nil {
		t.Fatal("reauthentication upgraded source")
	}
	if _, err = g.IssueManagementSession(p, q); err != nil {
		t.Fatal(err)
	}
	if autoSourceCheck(g, q) == nil {
		t.Fatal("retired unknown accepted")
	}
	if err = autoSourceCheck(g, p); err != nil {
		t.Fatal("password replacement rejected", err)
	}
}
func TestAutoPasswordSourceBindingAndLifecycle(t *testing.T) {
	g, p := autoSourceFixture(t)
	if _, err := g.IssueManagementSession(p); err != nil {
		t.Fatal(err)
	}
	changes := map[string]func(*Principal){
		"actor": func(q *Principal) { q.Actor += "x" }, "session": func(q *Principal) { q.Session += "x" },
		"epoch": func(q *Principal) { q.IdentityEpoch += "x" }, "version": func(q *Principal) { q.AuthVersion++ },
		"role": func(q *Principal) { q.Role = "viewer" }, "scope": func(q *Principal) { q.Scoped = true },
		"nil": func(q *Principal) { q.authority = nil }, "copy": func(q *Principal) { a := *q.authority; q.authority = &a },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			q := p
			change(&q)
			if autoSourceCheck(g, q) == nil {
				t.Fatal("mutated proof accepted")
			}
		})
	}
	g.mu.Lock()
	old := p.authority.expires
	p.authority.expires = g.now()
	g.mu.Unlock()
	if autoSourceCheck(g, p) == nil {
		t.Fatal("expiry boundary accepted")
	}
	g.mu.Lock()
	p.authority.expires = old.Add(time.Minute)
	g.state.WriteBlocked = true
	g.mu.Unlock()
	if autoSourceCheck(g, p) == nil {
		t.Fatal("write blocked accepted")
	}
	g.mu.Lock()
	g.state.WriteBlocked = false
	p.authority.retired = true
	g.mu.Unlock()
	if autoSourceCheck(g, p) == nil {
		t.Fatal("retired accepted")
	}
	g.Close()
	if autoSourceCheck(g, p) == nil {
		t.Fatal("closed accepted")
	}
}
