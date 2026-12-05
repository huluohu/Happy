package mcp

import (
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIndependentReaderFormalClaimsAndDowngrade(t *testing.T) {
	g := readerIssuedFixture(t, identity.Account{Username: "second-owner", DisplayName: "Second", Role: "owner"}, identity.Account{Username: "empty-reader", DisplayName: "Empty", Role: "viewer", Scoped: true})
	login := func(name string) core.Principal {
		t.Helper()
		p, e := g.AuthenticateIdentity(name, "synthetic enrolled server fixture", name+"-session")
		if e != nil {
			t.Fatal(e)
		}
		if _, e = g.IssueManagementSession(p); e != nil {
			t.Fatal(e)
		}
		return p
	}
	owner := login("fixture-owner")
	second := login("second-owner")
	empty := login("empty-reader")
	r := Reader{Gateway: g}
	grant := func(p core.Principal) Grant {
		return Grant{Principal: p, Expires: time.Now().Add(time.Minute), ReadServices: true, ServiceNames: map[string]bool{"alpha": true}}
	}
	plan, e := g.Preview(owner, core.Spec{Name: "alpha", Listen: "127.0.0.1:19990", Target: "127.0.0.1:19991", Enabled: false})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, plan.ID, "independent-service"); e != nil {
		t.Fatal(e)
	}
	forged := core.Principal{Actor: owner.Actor, Session: owner.Session, Role: owner.Role, IdentityEpoch: owner.IdentityEpoch, AuthVersion: owner.AuthVersion}
	changed := owner
	changed.Scoped = true
	changed.ServiceNames = map[string]bool{}
	for _, p := range []core.Principal{forged, changed} {
		if _, e = r.Call(grant(p), "happy.services.read", nil); e == nil {
			t.Fatal("forged formal claims accepted")
		}
		if len(r.Tools(grant(p))) != 0 {
			t.Fatal("forged tools listed")
		}
	}
	got, e := r.Call(grant(empty), "happy.services.read", nil)
	if e != nil || len(got.Services) != 0 || len(got.Runtime) != 0 {
		t.Fatal("explicit scoped-empty widened", got, e)
	}
	before, e := r.Call(grant(second), "happy.services.read", nil)
	if e != nil || len(before.Services) != 1 {
		t.Fatal("pre-downgrade read", before, e)
	}
	ap, e := g.PreviewAccountChange(owner, core.AccountDraft{Operation: "access", TargetID: second.Actor, Role: "viewer"}, "synthetic enrolled server fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(owner, ap.ID, "independent-downgrade"); e != nil {
		t.Fatal(e)
	}
	if _, e = r.Call(grant(second), "happy.services.read", nil); e == nil {
		t.Fatal("old owner authority survived downgrade")
	}
	refreshed := login("second-owner")
	if refreshed.Role != "viewer" {
		t.Fatal("not downgraded")
	}
	after, e := r.Call(grant(refreshed), "happy.services.read", nil)
	snapshot, se := g.Snapshot(refreshed)
	if e != nil || se != nil || len(after.Services) != len(snapshot.Services) {
		t.Fatal("new viewer did not retain authorized projection", after, e, se)
	}
}

func TestIndependentReaderRecoveryNeverUsesLegacyCompatibility(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	g, e := core.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	g.Close()
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var state map[string]json.RawMessage
	if e = json.Unmarshal(raw, &state); e != nil {
		t.Fatal(e)
	}
	verifier, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic recovery fixture")
	if e != nil {
		t.Fatal(e)
	}
	book, e := identity.NewBook(identity.Account{Username: "recovery-owner", DisplayName: "Recovery", Role: "owner"}, verifier)
	if e != nil {
		t.Fatal(e)
	}
	state["identity"], e = book.MarshalPrivate()
	if e != nil {
		t.Fatal(e)
	}
	state["schema"] = json.RawMessage("3")
	state["writeBlocked"] = json.RawMessage("false")
	raw, e = json.Marshal(state)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path+".identity-required", []byte("happy-identity-required-v1\n"), 0600); e != nil {
		t.Fatal(e)
	}
	g, e = core.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	owner, e := g.AuthenticateIdentity("recovery-owner", "synthetic recovery fixture", "recovery-before-fence")
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.Preview(owner, core.Spec{Name: "alpha", Listen: "127.0.0.1:19994", Target: "127.0.0.1:19995", Enabled: false})
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(path, path+".owned-before-failure"); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(path, 0700); e != nil {
		t.Fatal(e)
	}
	_, _ = g.Execute(owner, plan.ID, "owned-write-failure")
	if g.AuthenticationMode() != "recovery" {
		t.Fatal("not recovery")
	}
	r := Reader{Gateway: g}
	grant := Grant{Principal: core.Principal{Actor: "legacy", Session: "legacy", Role: "viewer"}, Expires: time.Now().Add(time.Minute), ReadServices: true, ServiceNames: map[string]bool{"alpha": true}}
	if len(r.Tools(grant)) != 0 {
		t.Fatal("recovery exposed legacy tool")
	}
	if _, e = r.Call(grant, "happy.services.read", nil); e == nil {
		t.Fatal("recovery accepted legacy authority")
	}
}
