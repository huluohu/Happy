package core

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

func TestIndependentMCPAuthorityRetirementAndOneShot(t *testing.T) {
	g, p := mcpIssuedFixture(t)
	a := "http://127.0.0.1:16666/api/mcp/read"
	req := MCPGrantRequest{Version: g.state.Version, Names: []string{"alpha"}, TTLSeconds: 60}
	forged := Principal{Actor: p.Actor, Session: p.Session, Role: p.Role, IdentityEpoch: p.IdentityEpoch, AuthVersion: p.AuthVersion}
	if _, e := g.PreviewMCPGrant(forged, req, a); e == nil {
		t.Fatal("forged owner accepted")
	}
	plan, e := g.PreviewMCPGrant(p, req, a)
	if e != nil {
		t.Fatal(e)
	}
	pending, e := g.PreviewMCPGrant(p, req, a)
	if e != nil {
		t.Fatal(e)
	}
	out, e := g.ExecuteMCPGrant(p, plan.ID, "independent-mint", a)
	if e != nil {
		t.Fatal(e)
	}
	results := make(chan string, 8)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(copy MCPGrantOutcome) { defer wg.Done(); results <- copy.Secret.Take() }(out)
	}
	wg.Wait()
	close(results)
	token := ""
	n := 0
	for v := range results {
		if v != "" {
			token = v
			n++
		}
	}
	if n != 1 {
		t.Fatalf("secret deliveries %d", n)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = g.ReadMCPGrant(ctx, token, a); e == nil {
		t.Fatal("cancel ignored")
	}
	if _, e = g.ReadMCPGrant(context.Background(), token, a); e != nil {
		t.Fatal("canceled read retired valid grant", e)
	}
	g.RevokeAccountSession(p)
	if _, e = g.ReadMCPGrant(context.Background(), token, a); e == nil {
		t.Fatal("revoked session token survived")
	}
	if _, e = g.ExecuteMCPGrant(p, pending.ID, "independent-late", a); e == nil {
		t.Fatal("revoked session minted")
	}
	q, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "independent-new")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(q); e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteMCPGrant(q, pending.ID, "independent-late", a); e == nil {
		t.Fatal("new session stole old review")
	}
	if _, e = g.ReadMCPGrant(context.Background(), token, a); e == nil {
		t.Fatal("new login revived token")
	}
}

func TestIndependentMCPStrictMetadataControls(t *testing.T) {
	g, p := mcpIssuedFixture(t)
	a := "http://127.0.0.1:16666/api/mcp/read"
	plan, e := g.PreviewMCPGrant(p, MCPGrantRequest{Version: g.state.Version, Names: []string{"alpha"}, TTLSeconds: 60}, a)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteMCPGrant(p, plan.ID, "independent-schema", a); e != nil {
		t.Fatal(e)
	}
	j := g.state.Jobs[len(g.state.Jobs)-1]
	raw, e := json.Marshal(j)
	if e != nil {
		t.Fatal(e)
	}
	for _, mut := range []string{
		strings.Replace(string(raw), `"grantId":`, `"grantId":"`+strings.Repeat("a", 48)+`","grantId":`, 1),
		strings.Replace(string(raw), `"names":["alpha"]`, `"names":null`, 1),
		strings.Replace(string(raw), `"mcpGrant":`, `"MCPGRANT":`, 1),
		strings.Replace(string(raw), `"configVersion":`, `"token":"synthetic-private","configVersion":`, 1),
	} {
		var parsed Job
		if json.Unmarshal([]byte(mut), &parsed) == nil {
			t.Fatal("malformed metadata accepted", mut)
		}
	}
	bad := clone(g.state)
	bad.Jobs = bad.Jobs[:len(bad.Jobs)-1]
	if validateStateFeatureSchema(bad) == nil {
		t.Fatal("orphan MCP audit accepted")
	}
	bad = clone(g.state)
	bad.Audit = bad.Audit[:len(bad.Audit)-1]
	if validateStateFeatureSchema(bad) == nil {
		t.Fatal("missing MCP audit accepted")
	}
}
