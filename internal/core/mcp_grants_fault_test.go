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

type mcpSaveObserveWriter struct {
	base  stateWriter
	after func()
}

func (w mcpSaveObserveWriter) Save(s diskState) error {
	if err := w.base.Save(s); err != nil {
		return err
	}
	w.after()
	return nil
}

func TestMCPGrantRechecksExpiryAfterDurableAudit(t *testing.T) {
	for _, tc := range []struct {
		name       string
		offset     time.Duration
		wantStatus string
	}{
		{"before-boundary", -time.Nanosecond, "active"},
		{"at-boundary", 0, "expired"},
		{"after-boundary", time.Nanosecond, "expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, p := mcpIssuedFixture(t)
			const audience = "http://127.0.0.1:16666/api/mcp/read"
			now := g.now().UTC()
			initial := now
			g.now = func() time.Time { return now }
			plan, err := g.PreviewMCPGrant(p, MCPGrantRequest{
				Version: g.state.Version, Names: []string{"alpha"}, TTLSeconds: 60,
			}, audience)
			if err != nil {
				t.Fatal(err)
			}
			g.writer = mcpSaveObserveWriter{base: g.writer, after: func() {
				now = plan.GrantExpires.Add(tc.offset)
			}}
			out, err := g.ExecuteMCPGrant(p, plan.ID, "mcp-delayed-audit", audience)
			if err != nil || out.Receipt.Status != "succeeded" || out.Receipt.PlanID != plan.ID || !out.Receipt.Expires.Equal(plan.GrantExpires) {
				t.Fatal("durable receipt was lost or reinterpreted", err)
			}
			last := g.state.Jobs[len(g.state.Jobs)-1]
			if last.ID != out.Receipt.ID || last.MCPGrant == nil || last.MCPGrant.GrantID != out.Receipt.GrantID {
				t.Fatal("confirmation did not match the committed audit")
			}
			token := out.Secret.Take()
			if tc.wantStatus == "active" {
				got, e := g.ReadMCPGrant(context.Background(), token, audience)
				if e != nil || len(got.Services) != 1 || got.Services[0].Name != "alpha" {
					t.Fatal("still-live owner-reviewed read failed", e)
				}
			} else if token != "" {
				t.Error("returned bearer after its approved expiry")
			}
			// Moving the clock back cannot revive an expired grant, or
			// extend a previously observed live one.
			now = initial
			want := tc.wantStatus
			if want == "active" {
				want = "invalidated"
			}
			list, err := g.ListMCPGrants(p)
			if err != nil || len(list.Items) != 1 || list.Items[0].Status != want {
				t.Errorf("grant status did not survive clock rollback, want %s", want)
			}
			if token != "" {
				if _, e := g.ReadMCPGrant(context.Background(), token, audience); e == nil {
					t.Error("old bearer usable after clock rollback")
				}
			}
			again, err := g.ExecuteMCPGrant(p, plan.ID, "mcp-delayed-audit", audience)
			if err != nil || again.Secret.Take() != "" || again.Receipt != out.Receipt {
				t.Fatal("exact receipt recovery changed the outcome or replayed a credential", err)
			}
		})
	}
}

func TestMCPGrantBackwardClockBeforeExpiryRetiresOriginalAccess(t *testing.T) {
	g, p := mcpIssuedFixture(t)
	g.mu.Lock()
	start := g.now().UTC()
	now := start
	g.now = func() time.Time { return now }
	g.mu.Unlock()
	moveClock := func(next time.Time) {
		g.mu.Lock()
		now = next
		g.mu.Unlock()
	}
	aud := "http://127.0.0.1:16666/api/mcp/read"
	req := MCPGrantRequest{Version: g.state.Version, Names: []string{"alpha"}, TTLSeconds: 60}
	plan, err := g.PreviewMCPGrant(p, req, aud)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := g.PreviewMCPGrant(p, req, aud)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := g.ExecuteMCPGrant(p, plan.ID, "mcp-time-initial", aud)
	if err != nil || issued.Secret == nil {
		t.Fatal("initial approval did not issue", err)
	}
	token := issued.Secret.Take()
	moveClock(start.Add(20 * time.Second))
	if _, err := g.ReadMCPGrant(context.Background(), token, aud); err != nil {
		t.Fatal("original access not live", err)
	}
	moveClock(start.Add(5 * time.Second))
	if _, err := g.ReadMCPGrant(context.Background(), token, aud); err == nil {
		t.Error("observed backward clock extended live old credential")
	}
	if _, err := g.ExecuteMCPGrant(p, pending.ID, "mcp-time-old-plan", aud); err == nil {
		t.Error("observed backward clock accepted old pending review")
	}
	if got, err := g.MCPGrantReceipt(p, plan.ID, "mcp-time-initial"); err != nil || got != issued.Receipt {
		t.Error("historical receipt was lost or changed", err)
	}
	moveClock(start.Add(21 * time.Second))
	if _, err := g.ReadMCPGrant(context.Background(), token, aud); err == nil {
		t.Error("clock recovery revived old credential")
	}
	next, err := g.PreviewMCPGrant(p, req, aud)
	if err != nil {
		t.Fatal("cannot separately review new access", err)
	}
	fresh, err := g.ExecuteMCPGrant(p, next.ID, "mcp-time-fresh", aud)
	if err != nil || fresh.Secret == nil {
		t.Fatal("fresh explicit approval unavailable", err)
	}
	if _, err := g.ReadMCPGrant(context.Background(), fresh.Secret.Take(), aud); err != nil {
		t.Fatal("fresh exact credential refused", err)
	}
}

func TestMCPGrantRollbackDuringAuditDoesNotIssueBearer(t *testing.T) {
	g, p := mcpIssuedFixture(t)
	const audience = "http://127.0.0.1:16666/api/mcp/read"
	g.mu.Lock()
	start := g.now().UTC()
	now := start
	g.now = func() time.Time { return now }
	g.mu.Unlock()
	plan, err := g.PreviewMCPGrant(p, MCPGrantRequest{
		Version: g.state.Version, Names: []string{"alpha"}, TTLSeconds: 60,
	}, audience)
	if err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	now = start.Add(20 * time.Second)
	g.writer = mcpSaveObserveWriter{base: g.writer, after: func() {
		// The writer is called while Execute holds Gateway.mu.
		now = start.Add(5 * time.Second)
	}}
	g.mu.Unlock()
	out, err := g.ExecuteMCPGrant(p, plan.ID, "mcp-rollback-audit", audience)
	if err != nil || out.Secret != nil || out.Receipt.Status != "succeeded" {
		t.Fatal("clock rollback must preserve only the committed audit, never a usable credential", err)
	}
	list, err := g.ListMCPGrants(p)
	if err != nil || len(list.Items) != 1 || list.Items[0].Status != "invalidated" {
		t.Fatal("ambiguous clock did not retire the exact grant", list, err)
	}
	saved, err := g.MCPGrantReceipt(p, plan.ID, "mcp-rollback-audit")
	if err != nil || saved != out.Receipt {
		t.Fatal("receipt recovery reinterpreted the original audit", err)
	}
}

func TestMCPGrantDeadlinesUseFirstClockBoundary(t *testing.T) {
	now := time.Now()
	past, future := now.Add(-time.Second), now.Add(time.Second)
	if mcpBeforeDeadline(now, past, future.UTC()) ||
		mcpBeforeDeadline(now, future, past.UTC()) ||
		mcpBeforeDeadline(now, now, future.UTC()) ||
		mcpBeforeDeadline(now, future, now.UTC()) ||
		!mcpBeforeDeadline(now, future, future.UTC()) {
		t.Fatal("an MCP grant must stop as soon as either deadline is reached")
	}
}

func TestMCPRegrantRefusesWhenExactSourceLeavesRetentionBeforeConfirmation(t *testing.T) {
	g, owner := mcpIssuedFixture(t)
	const audience = "http://127.0.0.1:16666/api/mcp/read"
	g.mu.Lock()
	start := g.now()
	now := start
	g.now = func() time.Time { return now }
	g.mu.Unlock()
	move := func(offset time.Duration) {
		g.mu.Lock()
		now = start.Add(offset)
		g.mu.Unlock()
	}

	req := MCPGrantRequest{Version: g.state.Version, Names: []string{"alpha"}, TTLSeconds: 60}
	plan, err := g.PreviewMCPGrant(owner, req, audience)
	if err != nil {
		t.Fatal(err)
	}
	original, err := g.ExecuteMCPGrant(owner, plan.ID, "mcp-live-source-issue", audience)
	if err != nil || original.Secret == nil {
		t.Fatal("original grant not issued", err)
	}
	req.SourceGrantID = original.Receipt.GrantID
	if _, err := g.PreviewMCPGrant(owner, req, audience); err == nil || err.Error() != "mcp_invalidated" {
		t.Fatal("active source became regrantable", err)
	}
	if _, err := g.RevokeMCPGrant(owner, req.SourceGrantID, "mcp-live-source-revoke"); err != nil {
		t.Fatal(err)
	}
	if _, err := g.PreviewMCPGrant(owner, req, "http://127.0.0.1:19988/api/mcp/read"); err == nil || err.Error() != "mcp_invalidated" {
		t.Fatal("new audience was accepted for the old grant", err)
	}
	move(15*time.Minute - time.Second)
	review, err := g.PreviewMCPGrant(owner, req, audience)
	if err != nil || review.SourceGrantID != req.SourceGrantID {
		t.Fatal("retained exact ended scope not reviewable", err)
	}
	move(15*time.Minute + time.Second)
	if !now.Before(review.Expires) {
		t.Fatal("fixture must preserve the fresh review window")
	}
	result, err := g.ExecuteMCPGrant(owner, review.ID, "mcp-live-source-replace", audience)
	if err == nil || err.Error() != "mcp_invalidated" || result.Secret != nil {
		t.Fatal("confirmation after original scope disappeared must refuse", err)
	}
	result, err = g.ExecuteMCPGrant(owner, review.ID, "mcp-live-source-replace", audience)
	if err == nil || err.Error() != "plan_missing" || result.Secret != nil {
		t.Fatal("retired review remained executable", err)
	}
}

func mcpEndedSourceFixture(t *testing.T) (*Gateway, Principal, MCPGrantRequest, string) {
	t.Helper()
	g, owner := mcpIssuedFixture(t)
	const audience = "http://127.0.0.1:16666/api/mcp/read"
	req := MCPGrantRequest{Version: g.state.Version, Names: []string{"alpha"}, TTLSeconds: 60}
	plan, err := g.PreviewMCPGrant(owner, req, audience)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := g.ExecuteMCPGrant(owner, plan.ID, "mcp-reservation-original", audience)
	if err != nil || issued.Secret == nil {
		t.Fatal("original grant", err)
	}
	token := issued.Secret.Take()
	if _, err := g.RevokeMCPGrant(owner, issued.Receipt.GrantID, "mcp-reservation-revoke"); err != nil {
		t.Fatal(err)
	}
	req.SourceGrantID = issued.Receipt.GrantID
	return g, owner, req, token
}

func TestMCPRegrantReservesOneReviewAndConsumesOnFirstConfirmation(t *testing.T) {
	g, owner, req, oldToken := mcpEndedSourceFixture(t)
	const audience = "http://127.0.0.1:16666/api/mcp/read"
	type previewResult struct {
		plan MCPGrantPlan
		err  error
	}
	start := make(chan struct{})
	previews := make(chan previewResult, 2)
	for range 2 {
		go func() {
			<-start
			plan, err := g.PreviewMCPGrant(owner, req, audience)
			previews <- previewResult{plan, err}
		}()
	}
	close(start)
	first, denied := <-previews, <-previews
	if first.err != nil {
		first, denied = denied, first
	}
	if first.err != nil || denied.err == nil || denied.err.Error() != "mcp_invalidated" || denied.plan.ID != "" {
		t.Fatal("two live reviews for one original source", first.err, denied.err)
	}
	if err := g.CancelMCPGrant(owner, first.plan.ID); err != nil {
		t.Fatal(err)
	}
	second, err := g.PreviewMCPGrant(owner, req, audience)
	if err != nil || second.ID == first.plan.ID {
		t.Fatal("cancel did not release the unused reservation", err)
	}
	if old, err := g.ExecuteMCPGrant(owner, first.plan.ID, "mcp-cancelled-regrant", audience); err == nil || old.Secret != nil {
		t.Fatal("cancelled old plan minted a credential", err)
	}

	type outcome struct {
		grant MCPGrantOutcome
		err   error
	}
	start = make(chan struct{})
	confirmations := make(chan outcome, 2)
	for _, key := range []string{"mcp-confirm-one", "mcp-confirm-two"} {
		go func() {
			<-start
			grant, err := g.ExecuteMCPGrant(owner, second.ID, key, audience)
			confirmations <- outcome{grant, err}
		}()
	}
	close(start)
	winner, loser := <-confirmations, <-confirmations
	if winner.err != nil {
		winner, loser = loser, winner
	}
	if winner.err != nil || winner.grant.Secret == nil || loser.err == nil || loser.grant.Secret != nil {
		t.Fatal("confirmation did not mint exactly one distinct replacement", winner.err, loser.err)
	}
	if _, err := g.PreviewMCPGrant(owner, req, audience); err == nil {
		t.Fatal("consumed source admitted another review")
	}
	if _, err := g.ReadMCPGrant(context.Background(), oldToken, audience); err == nil {
		t.Fatal("old credential became usable")
	}
}

func TestMCPRegrantUncertainSaveConsumesOriginalSource(t *testing.T) {
	g, owner, req, _ := mcpEndedSourceFixture(t)
	const audience = "http://127.0.0.1:16666/api/mcp/read"
	plan, err := g.PreviewMCPGrant(owner, req, audience)
	if err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	g.writer = mcpFaultWriter{base: g.writer, after: true}
	g.mu.Unlock()
	out, err := g.ExecuteMCPGrant(owner, plan.ID, "mcp-regrant-unknown", audience)
	if err == nil || err.Error() != "outcome_unknown" || out.Secret != nil {
		t.Fatal("uncertain replacement returned a bearer", err)
	}
	g.mu.Lock()
	source := g.mcp.grants[req.SourceGrantID]
	spent := source != nil && source.view.ReplacementStarted && source.pendingReplacement == ""
	g.mu.Unlock()
	if !spent {
		t.Fatal("uncertain replacement did not consume the original")
	}
	if _, err := g.PreviewMCPGrant(owner, req, audience); err == nil {
		t.Fatal("uncertain replacement reopened issuing authority")
	}
}
