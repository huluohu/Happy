package core

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestMCPGrantActiveCapacityExpiresAndReceiptEvictionCannotReplay(t *testing.T) {
	g, p := mcpIssuedFixture(t)
	g.mu.Lock()
	now := g.now()
	g.now = func() time.Time { return now }
	g.mu.Unlock()
	a := "http://127.0.0.1:16666/api/mcp/read"
	var first MCPGrantPlan
	for i := 0; i < 64; i++ {
		plan, e := g.PreviewMCPGrant(p, MCPGrantRequest{Version: g.state.Version, Names: []string{"alpha"}, TTLSeconds: 60}, a)
		if e != nil {
			t.Fatal(e)
		}
		if i == 0 {
			first = plan
		}
		if _, e = g.ExecuteMCPGrant(p, plan.ID, fmt.Sprintf("capacity-%d", i), a); e != nil {
			t.Fatal(i, e)
		}
	}
	plan, e := g.PreviewMCPGrant(p, MCPGrantRequest{Version: g.state.Version, Names: []string{"alpha"}, TTLSeconds: 60}, a)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteMCPGrant(p, plan.ID, "capacity-65", a); e == nil || e.Error() != "mcp_capacity" {
		t.Fatal("65 active accepted", e)
	}
	g.mu.Lock()
	now = now.Add(61 * time.Second)
	g.mu.Unlock()
	plan, e = g.PreviewMCPGrant(p, MCPGrantRequest{Version: g.state.Version, Names: []string{"alpha"}, TTLSeconds: 60}, a)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteMCPGrant(p, plan.ID, "capacity-after-expiry", a); e != nil {
		t.Fatal("lifetime capacity trap", e)
	}
	g.mu.Lock()
	now = now.Add(16 * time.Minute)
	g.mu.Unlock()
	list, e := g.ListMCPGrants(p)
	if e != nil || len(list.Items) != 0 {
		t.Fatal("retention cleanup", len(list.Items), e)
	}
	if _, e = g.ExecuteMCPGrant(p, first.ID, "capacity-0", a); e == nil || e.Error() != "plan_missing" {
		t.Fatal("receipt eviction reminted consumed review", e)
	}
}
func TestMCPGrantNewSessionCanDenyButCannotRecoverOldReceipt(t *testing.T) {
	g, p := mcpIssuedFixture(t)
	a := "http://127.0.0.1:16666/api/mcp/read"
	plan, e := g.PreviewMCPGrant(p, MCPGrantRequest{Version: g.state.Version, Names: []string{"alpha"}, TTLSeconds: 60}, a)
	if e != nil {
		t.Fatal(e)
	}
	out, e := g.ExecuteMCPGrant(p, plan.ID, "session-create", a)
	if e != nil {
		t.Fatal(e)
	}
	token := out.Secret.Take()
	q, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "mcp-second-session")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(q); e != nil {
		t.Fatal(e)
	}
	if _, e = g.MCPGrantReceipt(q, plan.ID, "session-create"); e == nil || e.Error() != "mcp_receipt_missing" {
		t.Fatal("new session recovered original receipt", e)
	}
	list, e := g.ListMCPGrants(q)
	if e != nil || len(list.Items) != 1 || list.Items[0].PlanID != plan.ID {
		t.Fatal("new session cannot locate old grant", e)
	}
	if _, e = g.RevokeMCPGrant(q, out.Receipt.GrantID, "session-deny"); e != nil {
		t.Fatal(e)
	}
	if _, e = g.ReadMCPGrant(context.Background(), token, a); e == nil {
		t.Fatal("old token survived revoke")
	}
}
