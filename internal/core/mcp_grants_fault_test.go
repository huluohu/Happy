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

func TestMCPGrantRevokeDoesNotRewriteExpiredReview(t *testing.T) {
	g, p := mcpIssuedFixture(t)
	g.mu.Lock()
	now := g.now().UTC()
	g.now = func() time.Time { return now }
	g.mu.Unlock()
	const audience = "http://127.0.0.1:16666/api/mcp/read"
	issue := func(seconds uint32, key string) MCPGrantOutcome {
		t.Helper()
		plan, err := g.PreviewMCPGrant(p, MCPGrantRequest{
			Version: g.state.Version, Names: []string{"alpha"}, TTLSeconds: seconds,
		}, audience)
		if err != nil {
			t.Fatal(err)
		}
		out, err := g.ExecuteMCPGrant(p, plan.ID, key, audience)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	old := issue(60, "mcp-ttl-first")
	sibling := issue(120, "mcp-ttl-sibling")
	oldToken, siblingToken := old.Secret.Take(), sibling.Secret.Take()
	list, err := g.ListMCPGrants(p)
	if err != nil || len(list.Items) != 2 || list.Items[0].Status != "active" || list.Items[1].Status != "active" {
		t.Fatal("review requires both grants active", err)
	}
	jobsBefore := len(g.state.Jobs)
	g.mu.Lock()
	now = old.Receipt.Expires
	g.mu.Unlock()
	const staleKey = "mcp-ttl-stale-revoke"
	if receipt, err := g.RevokeMCPGrant(p, old.Receipt.GrantID, staleKey); err == nil || err.Error() != "mcp_expired" || receipt.ID != "" {
		t.Fatal("stale revoke claimed an action", receipt, err)
	}
	if len(g.state.Jobs) != jobsBefore {
		t.Fatal("expired grant must not acquire a revoke audit")
	}
	list, err = g.ListMCPGrants(p)
	if err != nil || len(list.Items) != 2 {
		t.Fatal("cannot inspect both grant statuses", err)
	}
	for _, grant := range list.Items {
		want := "active"
		if grant.ID == old.Receipt.GrantID {
			want = "expired"
		}
		if grant.Status != want {
			t.Fatalf("grant status = %q, want %q", grant.Status, want)
		}
	}
	if _, err := g.MCPGrantReceipt(p, "", staleKey); err == nil || err.Error() != "mcp_receipt_missing" {
		t.Fatal("expired grant must not acquire a revoke receipt", err)
	}
	if _, err := g.ReadMCPGrant(context.Background(), oldToken, audience); err == nil {
		t.Fatal("expired token still readable")
	}
	if _, err := g.ReadMCPGrant(context.Background(), siblingToken, audience); err != nil {
		t.Fatal("stale revoke affected sibling", err)
	}
	const exactKey = "mcp-ttl-real-revoke"
	receipt, err := g.RevokeMCPGrant(p, sibling.Receipt.GrantID, exactKey)
	if err != nil || receipt.Status != "succeeded" || receipt.GrantID != sibling.Receipt.GrantID {
		t.Fatal("active sibling cannot be revoked", receipt, err)
	}
	again, err := g.RevokeMCPGrant(p, sibling.Receipt.GrantID, exactKey)
	if err != nil || again != receipt || len(g.state.Jobs) != jobsBefore+1 {
		t.Fatal("same-key recovery did not return exact original receipt", again, err)
	}
}
