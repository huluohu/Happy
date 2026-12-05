package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestOIDCPrivateCAProviderTrustIsIsolated(t *testing.T) {
	g, owner := profileGateway(t)
	viewer := oidcViewer(t, g, owner)
	fixture, provider := coreOIDCFixture(t, g)
	g.oidcRoots = nil
	approveCoreOIDC(t, g, owner, provider)
	if _, err := g.BeginOIDC(context.Background(), "owned", "without-private-ca"); err == nil {
		t.Fatal("untrusted private CA was accepted before provisioning")
	}
	g.closeOIDCLocked()
	if fixture.server.Certificate() == nil || !fixture.server.Certificate().IsCA {
		t.Fatal("owned fixture CA unavailable")
	}
	encoded := base64.StdEncoding.EncodeToString(fixture.server.Certificate().Raw)
	path := filepath.Join(localPrivateDir(t), "oidc.json")
	raw, err := json.Marshal(map[string]any{"version": 2, "providers": map[string]any{
		"owned": map[string]any{"issuer": provider.Config.Issuer, "trustRoots": []string{encoded}},
	}})
	if err != nil || os.WriteFile(path, raw, 0600) != nil {
		t.Fatal("construct owned OIDC input", err)
	}
	provisioned, err := LoadOIDCCredentials(path)
	if err != nil {
		t.Fatal("private issuer admission:", err)
	}
	t.Cleanup(provisioned.Close)
	g.oidcCredentials = provisioned
	if _, err := provisioned.ResolveOIDCSecret(context.Background(), "owned"); err == nil {
		t.Fatal("trust-only record exposed a client secret")
	}
	other := provider
	other.Config.ProviderID = "other"
	approveCoreOIDC(t, g, owner, other)
	if _, err := g.BeginOIDC(context.Background(), "other", "cross-provider"); err == nil {
		t.Fatal("another provider inherited the private issuer's root")
	}
	mapCoreOIDC(t, g, owner, fixture.subject, viewer.ID)
	callback := coreOIDCCallback(t, g, fixture, "native-private-issuer")
	principal, err := g.CompleteOIDC(context.Background(), "owned", "native-private-issuer", "private-issuer-session", callback)
	if err != nil || principal.Actor != viewer.ID || principal.Role != "viewer" {
		t.Fatal("approved private provider did not authenticate exact mapped viewer", err)
	}
	g.Close()
}

func TestOIDCPrivateIssuerRejectsAmbiguousPolicy(t *testing.T) {
	for _, raw := range []string{
		`{"version":2,"providers":{"a":{"clientSecret":null}}}`,
		`{"version":2,"providers":{"a":{"clientSecret":"eA==","issuer":"http://localhost"}}}`,
		`{"version":2,"providers":{"a":{"issuer":"https://localhost","trustRoots":null}}}`,
		`{"version":2,"providers":{"a":{"issuer":"https://localhost","trustRoots":[]}}}`,
		`{"version":2,"providers":{"a":{"issuer":"https://localhost","trustRoots":["eA=="]}}}`,
		`{"version":2,"providers":{"a":{"clientSecret":"eA=="},"a":{"clientSecret":"eQ=="}}}`,
		`{"version":1,"providers":{"a":{"clientSecret":"eA==","trustRoots":[]}}}`,
	} {
		if c, err := parseOIDCCredentials([]byte(raw)); err == nil {
			c.Close()
			t.Fatal("accepted malformed private policy", raw)
		}
	}
}

func TestOIDCPrivateIssuerCannotFollowUpdatedIssuerOrEndpoint(t *testing.T) {
	g, owner := profileGateway(t)
	fixture, draft := coreOIDCFixture(t, g)
	encoded := base64.StdEncoding.EncodeToString(fixture.server.Certificate().Raw)
	makeInput := func(issuer string) *OIDCCredentials {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"version": 2, "providers": map[string]any{
			"owned": map[string]any{"issuer": issuer, "trustRoots": []string{encoded}},
		}})
		c, err := parseOIDCCredentials(raw)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}
	approveCoreOIDC(t, g, owner, draft)
	g.oidcCredentials = makeInput(draft.Config.Issuer + "/different")
	if _, err := g.BeginOIDC(context.Background(), "owned", "changed-issuer"); err == nil {
		t.Fatal("changed issuer fell back to globally trusted test CA")
	}
	trust := makeInput(draft.Config.Issuer)
	g.oidcCredentials = trust
	draft.Config.TokenEndpoint = "https://127.0.0.1:1/token"
	delete(draft.Pins, fixture.server.URL+"/token")
	draft.Pins[draft.Config.TokenEndpoint] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	if _, err := trust.issuerRoots(draft.Config); err == nil {
		t.Fatal("custom trust did not reject the different authority before the HTTP client")
	}
	approveCoreOIDC(t, g, owner, draft)
	if _, err := g.BeginOIDC(context.Background(), "owned", "changed-endpoint"); err == nil {
		t.Fatal("custom trust followed a different token authority")
	}
}
