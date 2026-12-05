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

// Synthetic enrolled disk fixture only. Authentication and management issuance
// below are real core operations; no fabricated or modified Principal.
func readerIssuedFixture(t *testing.T, additional ...identity.Account) *core.Gateway {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	g, e := core.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	g.Close()
	v, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic enrolled server fixture")
	if e != nil {
		t.Fatal(e)
	}
	b, e := identity.NewBook(identity.Account{Username: "fixture-owner", DisplayName: "Fixture", Role: "owner"}, v)
	if e != nil {
		t.Fatal(e)
	}
	for _, account := range additional {
		b, e = b.Apply(b.Accounts()[0].ID, b.Version(), identity.Change{Operation: "create", Account: account, Verifier: v})
		if e != nil {
			t.Fatal(e)
		}
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var state map[string]json.RawMessage
	if e = json.Unmarshal(raw, &state); e != nil {
		t.Fatal(e)
	}
	state["schema"] = json.RawMessage("3")
	state["identity"], e = b.MarshalPrivate()
	if e != nil {
		t.Fatal(e)
	}
	raw, e = json.Marshal(state)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path+".identity-required", []byte("happy-identity-required-v1\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	g, e = core.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	return g
}

func TestReaderRealIssuedIdentityScopeAndRevocation(t *testing.T) {
	g := readerIssuedFixture(t, identity.Account{Username: "scoped-reader", DisplayName: "Reader", Role: "viewer", Scoped: true, ServiceNames: []string{"alpha"}})
	authenticate := func(name, session string) core.Principal {
		p, e := g.AuthenticateIdentity(name, "synthetic enrolled server fixture", session)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = g.IssueManagementSession(p); e != nil {
			t.Fatal(e)
		}
		return p
	}
	owner := authenticate("fixture-owner", "reader-owner-session")
	for _, name := range []string{"alpha", "beta"} {
		p, e := g.Preview(owner, core.Spec{Name: name, Listen: "127.0.0.1:19880", Target: "127.0.0.1:19881", Enabled: false})
		if e != nil {
			t.Fatal(e)
		}
		if _, e = g.Execute(owner, p.ID, "reader-create-"+name); e != nil {
			t.Fatal(e)
		}
	}
	scoped := authenticate("scoped-reader", "reader-scoped-session")
	r := Reader{Gateway: g}
	for _, tc := range []struct {
		name  string
		p     core.Principal
		names map[string]bool
		want  string
	}{{"owner", owner, map[string]bool{"alpha": true}, "alpha"}, {"scoped-intersection", scoped, map[string]bool{"alpha": true, "beta": true}, "alpha"}, {"scoped-empty", scoped, map[string]bool{"beta": true}, ""}} {
		t.Run(tc.name, func(t *testing.T) {
			grant := Grant{Principal: tc.p, Expires: time.Now().Add(time.Minute), ReadServices: true, ServiceNames: tc.names}
			got, e := r.Call(grant, "happy.services.read", map[string]any{})
			if e != nil {
				t.Fatal("issued principal read rejected", e)
			}
			if tc.want == "" {
				if len(got.Services) != 0 || len(got.Runtime) != 0 {
					t.Fatal("scope widened", got)
				}
			} else if len(got.Services) != 1 || got.Services[0].Name != tc.want || len(got.Runtime) != 1 {
				t.Fatal("wrong intersection", got)
			}
		})
	}
	grant := Grant{Principal: owner, Expires: time.Now().Add(time.Minute), ReadServices: true, ServiceNames: map[string]bool{"alpha": true}}
	g.RevokeAccountSession(owner)
	if _, e := r.Call(grant, "happy.services.read", map[string]any{}); e == nil {
		t.Fatal("revoked session read accepted")
	}
	if len(r.Tools(grant)) != 0 {
		t.Fatal("revoked tools listed")
	}
}
