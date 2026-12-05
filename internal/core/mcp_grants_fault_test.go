package core

import (
	"context"
	"errors"
	"testing"
	"time"
)

type mcpFaultWriter struct {
	base  stateWriter
	after bool
}

func (w mcpFaultWriter) Save(s diskState) error {
	if w.after {
		if e := w.base.Save(s); e != nil {
			return e
		}
	}
	return errors.New("synthetic audit failure")
}
func TestMCPGrantAuditFailureNeverActivates(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(map[bool]string{false: "before-save", true: "after-save-ack-loss"}[after], func(t *testing.T) {
			g, p := mcpIssuedFixture(t)
			aud := "http://127.0.0.1:16666/api/mcp/read"
			plan, e := g.PreviewMCPGrant(p, MCPGrantRequest{Version: g.state.Version, Names: []string{"alpha"}, TTLSeconds: 60}, aud)
			if e != nil {
				t.Fatal(e)
			}
			g.writer = mcpFaultWriter{g.writer, after}
			out, e := g.ExecuteMCPGrant(p, plan.ID, "mcp-fault", aud)
			if e == nil || e.Error() != "outcome_unknown" || out.Secret.Take() != "" || !g.state.WriteBlocked {
				t.Fatal("failed audit granted authority", e)
			}
			if len(g.mcp.grants) != 0 {
				t.Fatal("RAM grant activated")
			}
			if _, ok := g.mcp.plans[plan.ID]; ok {
				t.Fatal("review not consumed")
			}
			path := g.path
			g.Close()
			reopened, e := Open(path)
			if e != nil {
				t.Fatal("reopen", e)
			}
			defer reopened.Close()
			if reopened.mcp != nil {
				t.Fatal("durable audit revived grant")
			}
		})
	}
}
func TestMCPGrantRevokeAuditFailureStillDenies(t *testing.T) {
	g, p := mcpIssuedFixture(t)
	aud := "http://127.0.0.1:16666/api/mcp/read"
	plan, e := g.PreviewMCPGrant(p, MCPGrantRequest{Version: g.state.Version, Names: []string{"alpha"}, TTLSeconds: 60}, aud)
	if e != nil {
		t.Fatal(e)
	}
	out, e := g.ExecuteMCPGrant(p, plan.ID, "mcp-before-fault", aud)
	if e != nil {
		t.Fatal(e)
	}
	secret := out.Secret.Take()
	g.writer = mcpFaultWriter{g.writer, false}
	receipt, e := g.RevokeMCPGrant(p, out.Receipt.GrantID, "mcp-revoke-fault")
	if e == nil || receipt.Status != "unknown" || !g.state.WriteBlocked {
		t.Fatal("audit failure hidden", e)
	}
	if _, e = g.ReadMCPGrant(context.Background(), secret, aud); e == nil {
		t.Fatal("revocation restored authority")
	}
	if g.mcp.grants[out.Receipt.GrantID].view.Status != "revoked" {
		t.Fatal("no immediate deny")
	}
}

func TestMCPGrantObservedExpiryCannotReviveAfterClockRollback(t *testing.T) {
	g, p := mcpIssuedFixture(t)
	g.mu.Lock()
	now := g.now().UTC()
	g.now = func() time.Time { return now }
	g.mu.Unlock()
	aud := "http://127.0.0.1:16666/api/mcp/read"
	req := MCPGrantRequest{Version: g.state.Version, Names: []string{"alpha"}, TTLSeconds: 60}
	plan, e := g.PreviewMCPGrant(p, req, aud)
	if e != nil {
		t.Fatal(e)
	}
	pending, e := g.PreviewMCPGrant(p, req, aud)
	if e != nil {
		t.Fatal(e)
	}
	out, e := g.ExecuteMCPGrant(p, plan.ID, "mcp-rollback-issue", aud)
	if e != nil {
		t.Fatal(e)
	}
	secret := out.Secret.Take()
	original := now
	g.mu.Lock()
	now = now.Add(61 * time.Second)
	g.mu.Unlock()
	view, e := g.ListMCPGrants(p)
	if e != nil || !view.ObservedAt.Equal(now) || len(view.Items) != 1 || view.Items[0].Status != "expired" {
		t.Fatal("expiry observation", view, e)
	}
	g.mu.Lock()
	now = original
	g.mu.Unlock()
	if _, e = g.ReadMCPGrant(context.Background(), secret, aud); e == nil {
		t.Fatal("clock rollback revived token")
	}
	if _, e = g.ExecuteMCPGrant(p, pending.ID, "mcp-rollback-pending", aud); e == nil {
		t.Fatal("clock rollback revived expired review")
	}
}

func TestMCPGrantReadDoesNotQueueBehindWriter(t *testing.T) {
	g, p := mcpIssuedFixture(t)
	aud := "http://127.0.0.1:16666/api/mcp/read"
	plan, e := g.PreviewMCPGrant(p, MCPGrantRequest{Version: g.state.Version, Names: []string{"alpha"}, TTLSeconds: 60}, aud)
	if e != nil {
		t.Fatal(e)
	}
	out, e := g.ExecuteMCPGrant(p, plan.ID, "read-budget", aud)
	if e != nil {
		t.Fatal(e)
	}
	token := out.Secret.Take()
	g.mu.Lock()
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _, e := g.ReadMCPGrant(ctx, token, aud); done <- e }()
	select {
	case e := <-done:
		if e == nil || e.Error() != "mcp_busy" {
			t.Errorf("expected busy, got %v", e)
		}
	case <-time.After(200 * time.Millisecond):
		t.Error("read queued behind writer instead of bounded rejection")
	}
	cancel()
	g.mu.Unlock()
}
