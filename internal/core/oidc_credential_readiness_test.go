package core

import (
	"context"
	"testing"
)

func TestOIDCConfidentialProviderRequiresItsOwnNativeCredential(t *testing.T) {
	g, owner := profileGateway(t)
	_, confidential := coreOIDCFixture(t, g)
	confidential.Config.ClientAuth = "client_secret_basic"
	public := confidential
	public.Config.ProviderID = "owned-public"
	public.Config.ClientAuth = "none"
	material, err := parseOIDCCredentials([]byte(`{"version":1,"providers":{"owned":{"clientSecret":"eA=="}}}`))
	if err != nil {
		t.Fatal(err)
	}
	defer material.Close()
	g.oidcCredentials = material
	approveCoreOIDC(t, g, owner, confidential)
	approveCoreOIDC(t, g, owner, public)
	if providers := g.OIDCLoginProviders(); len(providers) != 2 {
		t.Fatalf("correctly provisioned providers missing: %v", providers)
	}
	changed := confidential
	changed.Config.ClientID = "another-owned-client"
	plan, err := g.PreviewOIDCProvider(owner, changed, oidcOwnerPassword)
	if err != nil {
		t.Fatal(err)
	}
	material.Close()
	if _, err = g.ExecuteOIDCChange(owner, plan.ID, "owned-closed-snapshot"); err == nil || err.Error() != "oidc_credential_unavailable" {
		t.Fatalf("staged provider applied after losing its credential: %v", err)
	}
	cfgBeforeRestart, err := g.ReadOIDCConfiguration(owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, provider := range cfgBeforeRestart.Providers {
		if provider.Config.ProviderID == confidential.Config.ProviderID && provider.Config.ClientID != confidential.Config.ClientID {
			t.Fatal("refused change modified the active provider")
		}
	}
	path, roots := g.path, g.oidcRoots
	g.Close()
	// On restart the operator's private file still exists, but it now only
	// provisions a different provider. Do not advertise a doomed sign-in.
	other, err := parseOIDCCredentials([]byte(`{"version":1,"providers":{"unrelated":{"clientSecret":"eQ=="}}}`))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	reopened, err := OpenWithOptions(path, OpenOptions{OIDCTrustRoots: roots, OIDCCredentials: other})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if providers := reopened.OIDCLoginProviders(); len(providers) != 1 || providers[0].ProviderID != "owned-public" {
		t.Fatalf("missing confidential credential hid the wrong provider or still advertised login: %v", providers)
	}
	if auth, err := reopened.BeginOIDC(context.Background(), "owned", "owned-confidential-start"); err == nil || auth.URL != "" {
		t.Fatal("confidential provider admitted a start without its native credential")
	}
	auth, err := reopened.BeginOIDC(context.Background(), "owned-public", "owned-public-start")
	if err != nil || auth.URL == "" {
		t.Fatal("working public provider was not admitted", err)
	}
	reopened.CancelOIDCLogin("owned-public", "owned-public-start", auth.State)
	p, err := reopened.AuthenticateIdentity("fixture-owner", oidcOwnerPassword, "reopened-owner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = reopened.IssueManagementSession(p); err != nil {
		t.Fatal(err)
	}
	cfg, err := reopened.ReadOIDCConfiguration(p)
	if err != nil || len(cfg.Providers) != 2 {
		t.Fatal("owner cannot remediate surviving provider configuration", err)
	}
	absent := confidential
	absent.Config.ProviderID = "not-provisioned"
	if _, err = reopened.PreviewOIDCProvider(p, absent, oidcOwnerPassword); err == nil || err.Error() != "oidc_credential_unavailable" {
		t.Fatalf("enabled native provider without its own credential was approved: %v", err)
	}
	confidential.Enabled = false
	approveCoreOIDC(t, reopened, p, confidential) // disabling a broken provider must still work
	confidential.Enabled = true
	if _, err = reopened.PreviewOIDCProvider(p, confidential, oidcOwnerPassword); err == nil || err.Error() != "oidc_credential_unavailable" {
		t.Fatalf("native provider re-enabled without restored credential: %v", err)
	}
}
