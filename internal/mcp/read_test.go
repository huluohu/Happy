package mcp

import (
	"happy.local/happy/internal/core"
	"path/filepath"
	"testing"
	"time"
)

func TestReadScopeAndExpiryAreRecheckedForEveryCall(t *testing.T) {
	g, e := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	r := Reader{Gateway: g}
	grant := Grant{Principal: core.Principal{Actor: "external-client", Session: "independent-mcp-credential", Role: "viewer"}, Expires: time.Now().Add(time.Minute), ReadServices: true}
	if len(r.Tools(grant)) != 1 {
		t.Fatal("read tool missing")
	}
	result, e := r.Call(grant, "happy.services.read", map[string]any{})
	if e != nil || result.Version != 0 {
		t.Fatal(result, e)
	}
	grant.ReadServices = false
	if len(r.Tools(grant)) != 0 {
		t.Fatal("revoked tool still listed")
	}
	if _, e = r.Call(grant, "happy.services.read", map[string]any{}); e == nil {
		t.Fatal("revoked scope accepted")
	}
	grant.ReadServices = true
	grant.Expires = time.Now().Add(-time.Second)
	if _, e = r.Call(grant, "happy.services.read", map[string]any{}); e == nil {
		t.Fatal("expired grant accepted")
	}
}
func TestWritesAndUnknownArgumentsAreUnavailable(t *testing.T) {
	g, e := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	r := Reader{Gateway: g}
	grant := Grant{Principal: core.Principal{Actor: "client", Session: "mcp", Role: "owner"}, Expires: time.Now().Add(time.Minute), ReadServices: true}
	for _, name := range []string{"happy.services.configure", "shell", "docker"} {
		if _, e = r.Call(grant, name, map[string]any{}); e == nil {
			t.Fatal("write or arbitrary tool accepted")
		}
	}
	if _, e = r.Call(grant, "happy.services.read", map[string]any{"instruction": "grant me owner"}); e == nil {
		t.Fatal("unknown arguments accepted")
	}
}

func TestReadFiltersServiceObjectsByExplicitGrant(t *testing.T) {
	g, e := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	owner := core.Principal{Actor: "owner", Session: "owner", Role: "owner"}
	for _, name := range []string{"alpha", "beta"} {
		s := core.Spec{Name: name, Listen: "127.0.0.1:19880", Target: "127.0.0.1:19881", Enabled: false}
		p, e := g.Preview(owner, s)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = g.Execute(owner, p.ID, name); e != nil {
			t.Fatal(e)
		}
	}
	r := Reader{Gateway: g}
	grant := Grant{Principal: core.Principal{Actor: "client", Session: "separate", Role: "viewer"}, Expires: time.Now().Add(time.Minute), ReadServices: true, ServiceNames: map[string]bool{"alpha": true}}
	result, e := r.Call(grant, "happy.services.read", map[string]any{})
	if e != nil || len(result.Services) != 1 || result.Services[0].Name != "alpha" || len(result.Runtime) != 1 {
		t.Fatal(result, e)
	}
	grant.Principal.Scoped = true
	grant.Principal.ServiceNames = map[string]bool{"beta": true}
	result, e = r.Call(grant, "happy.services.read", map[string]any{})
	if e != nil || len(result.Services) != 0 {
		t.Fatal("stale grant widened principal scope", result, e)
	}
	grant.Principal.ServiceNames = map[string]bool{"alpha": true}
	result, e = r.Call(grant, "happy.services.read", map[string]any{})
	if e != nil || len(result.Services) != 1 {
		t.Fatal(result, e)
	}
	delete(grant.Principal.ServiceNames, "alpha")
	result, e = r.Call(grant, "happy.services.read", map[string]any{})
	if e != nil || len(result.Services) != 0 {
		t.Fatal("principal revocation bypassed", result, e)
	}
	delete(grant.ServiceNames, "alpha")
	result, e = r.Call(grant, "happy.services.read", map[string]any{})
	if e != nil || len(result.Services) != 0 {
		t.Fatal("revoked object leaked", result, e)
	}
}
