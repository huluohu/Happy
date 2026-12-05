package core

import (
	"encoding/json"
	"happy.local/happy/internal/identity"
	"strings"
	"testing"
	"time"
)

func TestBusinessAuthStageSessionBoundAndRAMOnly(t *testing.T) {
	g, p := credentialGateway(t)
	stage, e := g.StageBusinessAuth(p, "site", "visitor", "correct horse synthetic business password")
	if e != nil {
		t.Fatal(e)
	}
	other, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "another-session")
	if e != nil {
		t.Fatal(e)
	}
	if g.DiscardBusinessAuthStage(other, stage.ID) == nil {
		t.Fatal("another session discarded stage")
	}
	raw, _ := json.Marshal(g.state)
	for _, secret := range []string{stage.ID, "visitor", "correct horse synthetic business password"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("secret persisted")
		}
	}
	g.RevokeAccountSession(p)
	if len(g.businessAuthStages) != 0 {
		t.Fatal("logout retained stage")
	}
}
func TestBusinessAuthStageRejectsRevocationDuringHash(t *testing.T) {
	g, p := credentialGateway(t)
	_, e := g.stageBusinessAuth(p, "site", "visitor", "correct horse synthetic business password", func(pw *identity.Passwords, password string) (identity.Verifier, error) {
		g.RevokeAccountSession(p)
		return pw.Hash(password)
	})
	if e == nil || len(g.businessAuthStages) != 0 {
		t.Fatal("revoked derivation retained authority", e)
	}
}
func TestBusinessAuthStageExpiryAndCapacity(t *testing.T) {
	g, p := credentialGateway(t)
	for i := 0; i < 4; i++ {
		if _, e := g.StageBusinessAuth(p, "site", "visitor", "correct horse synthetic business password"); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := g.StageBusinessAuth(p, "site", "visitor", "correct horse synthetic business password"); e == nil {
		t.Fatal("per-authority stage cap ignored")
	}
	now := g.now()
	g.now = func() time.Time { return now.Add(3 * time.Minute) }
	stage, e := g.StageBusinessAuth(p, "site", "visitor", "correct horse synthetic business password")
	if e != nil || stage.ID == "" || len(g.businessAuthStages) != 1 {
		t.Fatal("expired stages not reclaimed", e)
	}
}
