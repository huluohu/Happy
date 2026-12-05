package core

import (
	"context"
	"encoding/json"
	"testing"
)

// Owned real crypto; only PUBLIC DTOs are printed, never keys/passwords/cookies.
func TestPasskeyPublicUIGolden(t *testing.T) {
	g, p := pkGateway(t)
	origin := "https://happy.example.test"
	registration, e := g.BeginPasskeyEnrollment(context.Background(), p, "synthetic persistent identity fixture", "UI &钥", "owned-golden-browser-secret")
	if e != nil {
		t.Fatal(e)
	}
	proof, _, _ := pkRegistration(t, registration.Options.Response.Challenge.String(), origin, 5)
	plan, e := g.PreviewPasskeyEnrollment(context.Background(), p, registration.ID, "owned-golden-browser-secret", proof)
	if e != nil {
		t.Fatal(e)
	}
	job, e := g.ExecutePasskeyChange(p, plan.ID, "golden-fixture")
	if e != nil {
		t.Fatal(e)
	}
	view, e := g.ReadPasskeys(p)
	if e != nil {
		t.Fatal(e)
	}
	assertion, e := g.BeginPasskeyLogin(context.Background(), "fixture-owner", "owned-golden-login-secret")
	if e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(map[string]any{"registration": registration, "assertion": assertion, "plan": plan, "view": view, "job": job})
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("PASSKEY_PUBLIC_GOLDEN=%s", raw)
}
