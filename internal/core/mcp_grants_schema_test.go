package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPGrantSchema34AndAuditBinding(t *testing.T) {
	g, p := mcpIssuedFixture(t)
	a := "http://127.0.0.1:16666/api/mcp/read"
	plan, e := g.PreviewMCPGrant(p, MCPGrantRequest{Version: g.state.Version, Names: []string{"alpha"}, TTLSeconds: 60}, a)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteMCPGrant(p, plan.ID, "mcp-schema", a); e != nil {
		t.Fatal(e)
	}
	if !supportedStateSchema(mcpGrantAuditSchema) || !supportedStateSchema(cloudflareDNSSchema) || supportedStateSchema(37) {
		t.Fatal("schema bounds")
	}
	if e = validateStateFeatureSchema(g.state); e != nil {
		t.Fatal("valid34", e)
	}
	for _, n := range []int{3, 33} {
		bad := clone(g.state)
		bad.Schema = n
		if validateStateFeatureSchema(bad) == nil {
			t.Fatal("lower schema carried MCP", n)
		}
	}
	bad := clone(g.state)
	bad.Audit[len(bad.Audit)-1].MCPGrant.Names[0] = "beta"
	if g.state.Audit[len(g.state.Audit)-1].MCPGrant.Names[0] != "alpha" {
		t.Fatal("clone aliases metadata")
	}
	if validateStateFeatureSchema(bad) == nil {
		t.Fatal("mismatched audit accepted")
	}
	job := g.state.Jobs[len(g.state.Jobs)-1]
	raw, _ := json.Marshal(job)
	for _, mut := range []string{strings.Replace(string(raw), `"mcpGrant":{`, `"mcpGrant":null,"unexpected":{`, 1), strings.Replace(string(raw), `"grantId":`, `"extra":1,"grantId":`, 1), strings.Replace(string(raw), `"names":["alpha"]`, `"names":["alpha","alpha"]`, 1), strings.Replace(string(raw), `"mcp.grant.create"`, `"tcp.configure"`, 1)} {
		var got Job
		if json.Unmarshal([]byte(mut), &got) == nil {
			t.Fatal("malformed MCP metadata accepted")
		}
	}
}
func TestMCPGrantAuditMetadataSurvivesAuthorizedExport(t *testing.T) {
	g, p := mcpIssuedFixture(t)
	a := "http://127.0.0.1:16666/api/mcp/read"
	plan, e := g.PreviewMCPGrant(p, MCPGrantRequest{Version: g.state.Version, Names: []string{"alpha"}, TTLSeconds: 60}, a)
	if e != nil {
		t.Fatal(e)
	}
	out, e := g.ExecuteMCPGrant(p, plan.ID, "mcp-export", a)
	if e != nil {
		t.Fatal(e)
	}
	for _, f := range []AuditExportFormat{AuditExportCSV, AuditExportMarkdown} {
		x, e := g.ExportAuditAs(p, AuditQuery{Limit: 50, Action: mcpGrantCreateOperation}, "en", f)
		if e != nil {
			t.Fatal(e)
		}
		if !strings.Contains(x.Content, out.Receipt.GrantID) || !strings.Contains(x.Content, "alpha") || !strings.Contains(x.Content, out.Receipt.Expires.Format("2006-01-02T15:04:05")) {
			t.Fatal("audit metadata dropped", f)
		}
	}
}

func TestMCPGrantPublicJobRetainsTypedOperation(t *testing.T) {
	g, p := mcpIssuedFixture(t)
	a := "http://127.0.0.1:16666/api/mcp/read"
	plan, e := g.PreviewMCPGrant(p, MCPGrantRequest{Version: g.state.Version, Names: []string{"alpha"}, TTLSeconds: 60}, a)
	if e != nil {
		t.Fatal(e)
	}
	out, e := g.ExecuteMCPGrant(p, plan.ID, "public-mcp", a)
	if e != nil {
		t.Fatal(e)
	}
	state, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, j := range state.Jobs {
		if j.ID == out.Receipt.ID {
			found = true
			if j.Operation != mcpGrantCreateOperation || j.MCPGrant == nil {
				t.Fatal("public typed operation stripped", j.Operation)
			}
		}
	}
	if !found {
		t.Fatal("public job absent")
	}
	for _, j := range state.Jobs {
		if j.ID == out.Receipt.ID {
			b, _ := json.Marshal(j)
			t.Log("PUBLIC_JOB=" + string(b))
		}
	}
	page, e := g.QueryAudit(p, AuditQuery{Limit: 50, Action: mcpGrantCreateOperation})
	if e != nil || len(page.Entries) != 1 {
		t.Fatal("public audit", e)
	}
	b, _ := json.Marshal(page.Entries[0])
	t.Log("PUBLIC_AUDIT_ENTRY=" + string(b))
}
