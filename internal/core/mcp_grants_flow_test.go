package core

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func mcpIssuedFixture(t *testing.T) (*Gateway, Principal) {
	t.Helper()
	g, p := profileGateway(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"alpha", "beta"} {
		plan, e := g.Preview(p, Spec{Name: name, Listen: "127.0.0.1:19880", Target: "127.0.0.1:19881", Enabled: false})
		if e != nil {
			t.Fatal(e)
		}
		if _, e = g.Execute(p, plan.ID, "mcp-create-"+name); e != nil {
			t.Fatal(e)
		}
	}
	return g, p
}

func TestMCPGrantIssuedUserReadAuditAndRevoke(t *testing.T) {
	g, p := mcpIssuedFixture(t)
	audience := "http://127.0.0.1:16666/api/mcp/read"
	before, e := g.Snapshot(p)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.PreviewMCPGrant(p, MCPGrantRequest{Version: before.Version, Names: []string{"alpha"}, TTLSeconds: 60}, audience)
	if e != nil {
		t.Fatal(e)
	}
	if g.state.Schema >= 34 {
		t.Fatal("preview promoted schema")
	}
	outcome, e := g.ExecuteMCPGrant(p, plan.ID, "mcp-first-issue", audience)
	if e != nil {
		t.Fatal(e)
	}
	secret := outcome.Secret.Take()
	if len(secret) != 64 {
		t.Fatal("missing first-only token")
	}
	if outcome.Secret.Take() != "" {
		t.Fatal("secret released twice")
	}
	if outcome.Receipt.Status != "succeeded" || g.state.Schema != 34 || g.state.Version != before.Version {
		t.Fatal("wrong audit transaction")
	}
	got, e := g.ReadMCPGrant(context.Background(), secret, audience)
	if e != nil || len(got.Services) != 1 || got.Services[0].Name != "alpha" {
		t.Fatal("issued read", got, e)
	}
	retry, e := g.ExecuteMCPGrant(p, plan.ID, "mcp-first-issue", audience)
	if e != nil || retry.Secret.Take() != "" || retry.Receipt.ID != outcome.Receipt.ID {
		t.Fatal("secret replay", e)
	}
	raw, e := os.ReadFile(g.path)
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(raw), secret) || strings.Contains(string(raw), p.Session) {
		t.Fatal("secret entered durable state")
	}
	if !strings.Contains(string(raw), `"mcpGrant"`) {
		t.Fatal("missing durable metadata")
	}
	var disk diskState
	if e = json.Unmarshal(raw, &disk); e != nil {
		t.Fatal(e)
	}
	job := disk.Jobs[len(disk.Jobs)-1]
	audit := disk.Audit[len(disk.Audit)-1]
	if job.MCPGrant == nil || audit.MCPGrant == nil || job.MCPGrant.GrantID != outcome.Receipt.GrantID || audit.MCPGrant.GrantID != job.MCPGrant.GrantID {
		t.Fatal("audit missing grant association")
	}
	if len(job.MCPGrant.Names) != 1 || job.MCPGrant.Names[0] != "alpha" || job.MCPGrant.Expires.IsZero() {
		t.Fatal("audit scope/expiry missing")
	}
	revoked, e := g.RevokeMCPGrant(p, outcome.Receipt.GrantID, "mcp-revoke")
	if e != nil || revoked.Status != "succeeded" {
		t.Fatal(e)
	}
	if _, e = g.ReadMCPGrant(context.Background(), secret, audience); e == nil {
		t.Fatal("revoked grant read succeeded")
	}
}

func TestMCPGrantUnissuedAndChangedConfigurationDenied(t *testing.T) {
	g, p := mcpIssuedFixture(t)
	audience := "http://127.0.0.1:16666/api/mcp/read"
	unissued, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "unissued-mcp")
	if e != nil {
		t.Fatal(e)
	}
	req := MCPGrantRequest{Version: g.state.Version, Names: []string{"alpha"}, TTLSeconds: 60}
	if _, e = g.PreviewMCPGrant(unissued, req, audience); e == nil {
		t.Fatal("non-management authority minted")
	}
	plan, e := g.PreviewMCPGrant(p, req, audience)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteMCPGrant(p, plan.ID, "mcp-wrong-audience", "http://127.0.0.1:16667/api/mcp/read"); e == nil {
		t.Fatal("audience substitution")
	}
	out, e := g.ExecuteMCPGrant(p, plan.ID, "mcp-right-audience", audience)
	if e != nil {
		t.Fatal(e)
	}
	secret := out.Secret.Take()
	change, e := g.Preview(p, Spec{Name: "beta", Listen: "127.0.0.1:19882", Target: "127.0.0.1:19883", Enabled: false})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, change.ID, "mcp-change-beta"); e != nil {
		t.Fatal(e)
	}
	if _, e = g.ReadMCPGrant(context.Background(), secret, audience); e == nil {
		t.Fatal("configuration change did not invalidate")
	}
}
