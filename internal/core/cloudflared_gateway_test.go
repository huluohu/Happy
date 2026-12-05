package core

import (
	"context"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/identity"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func cloudflaredGatewayFixture(t *testing.T) (*Gateway, Principal, *CloudflaredCredentials, CloudflaredDraft) {
	t.Helper()
	path := cloudflaredPrivateFixture(t)
	component, e := OpenCloudflaredComponent(context.Background(), path)
	if e != nil {
		t.Fatal(e)
	}
	g, p := fileInitializationGateway(t)
	credential := filepath.Join(localPrivateDir(t), "synthetic.json")
	if e = os.WriteFile(credential, cloudflaredSyntheticDocument(cloudflaredSyntheticTunnel), 0600); e != nil {
		t.Fatal(e)
	}
	resolver, e := LoadCloudflaredCredentials(credential)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { g.Close(); resolver.Close() })
	if e = g.ConfigureCloudflared(context.Background(), component, resolver); e != nil {
		component.Close(context.Background())
		t.Fatal(e)
	}
	source := textSpecFixture()
	source.Name = "owned-http"
	source.Listen = freeAddress(t)
	_, port, _ := net.SplitHostPort(source.Listen)
	source.HTTPHost = "business.test:" + port
	applyShared(t, g, p, source, NewID())
	return g, p, resolver, CloudflaredDraft{Name: "prepared-tunnel", Version: g.state.Version, SourceService: source.Name, TunnelID: cloudflaredSyntheticTunnel, Hostname: "owned-fixture.example"}
}
func TestCloudflaredGatewayPreparationPersistsNotLive(t *testing.T) {
	g, p, _, draft := cloudflaredGatewayFixture(t)
	review, e := g.PreviewCloudflaredPreparation(context.Background(), p, draft)
	if e != nil {
		t.Fatal(e)
	}
	if review.Operation != "cloudflared.prepare" || review.LiveAvailable || review.BlockedReason != "remote_origin_scope_unproven" {
		t.Fatal("prepared mistaken for live", review)
	}
	other, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "another-cloudflared-session")
	if e != nil {
		t.Fatal(e)
	}
	key := "k-" + strings.Repeat("b", 32)
	if _, e = g.ExecuteCloudflaredPreparation(context.Background(), other, review.ID, key); e == nil {
		t.Fatal("foreign session accepted approval")
	}
	job, e := g.ExecuteCloudflaredPreparation(context.Background(), p, review.ID, key)
	if e != nil || job.Status != "succeeded" || job.Operation != "cloudflared.prepare" {
		t.Fatal(job, e)
	}
	again, e := g.ExecuteCloudflaredPreparation(context.Background(), p, review.ID, key)
	if e != nil || again.ID != job.ID {
		t.Fatal("idempotency lost", again, e)
	}
	receipt, e := g.CloudflaredReceipt(p, review.ID)
	if e != nil || receipt.ID != job.ID {
		t.Fatal("exact receipt", receipt, e)
	}
	state, e := g.CloudflaredStatus(p)
	if e != nil || state.LiveAvailable || len(state.Services) != 1 || state.Services[0].Runtime != "unavailable" {
		t.Fatal(state, e)
	}
	if _, e = g.StartCloudflared(p, draft.Name); e == nil {
		t.Fatal("unsafe live runtime available")
	}
	disk, e := load(g.path)
	if e != nil || disk.Schema != 28 || disk.Cloudflared == nil || len(disk.Cloudflared.Services) != 1 {
		t.Fatal("not durable schema28 preparation", e)
	}
	raw, e := json.Marshal(state)
	if e != nil || strings.Contains(string(raw), strings.Repeat("a", 32)) || strings.Contains(string(raw), "TunnelSecret") {
		t.Fatal("private credential escaped status", e)
	}
	public, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, j := range public.Jobs {
		if j.ID == job.ID {
			found = j.Operation == "cloudflared.prepare"
		}
	}
	if !found {
		t.Fatal("public receipt operation lost")
	}
	g.Close()
	restored, e := Open(g.path)
	if e != nil {
		t.Fatal(e)
	}
	defer restored.Close()
	rp, e := restored.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "reopened-cloudflared-session")
	if e != nil {
		t.Fatal(e)
	}
	status, e := restored.CloudflaredStatus(rp)
	if e != nil || len(status.Services) != 1 || status.Services[0].Runtime != "unavailable" || status.ComponentAvailable {
		t.Fatal("reopen adopted native process", status, e)
	}
}
func TestCloudflaredGatewayPreparationRejectsChangedSourceAndRevocation(t *testing.T) {
	g, p, resolver, draft := cloudflaredGatewayFixture(t)
	review, e := g.PreviewCloudflaredPreparation(context.Background(), p, draft)
	if e != nil {
		t.Fatal(e)
	}
	source := copySpec(g.state.Services[0])
	source.HTTPText.Body = "changed approved source"
	applyShared(t, g, p, source, NewID())
	if _, e = g.ExecuteCloudflaredPreparation(context.Background(), p, review.ID, "k-"+strings.Repeat("c", 32)); e == nil {
		t.Fatal("changed source accepted")
	}
	draft.Version = g.state.Version
	review, e = g.PreviewCloudflaredPreparation(context.Background(), p, draft)
	if e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	pending := len(g.cloudflared.plans)
	g.mu.Unlock()
	if pending != 1 {
		t.Fatal("stale source plan held approval queue", pending)
	}
	resolver.Close()
	if _, e = g.ExecuteCloudflaredPreparation(context.Background(), p, review.ID, "k-"+strings.Repeat("d", 32)); e == nil {
		t.Fatal("closed credential resolver accepted")
	}
	g.RevokeAccountSession(p)
	if _, e = g.CloudflaredStatus(p); e == nil {
		t.Fatal("revoked owner retained status access")
	}
}

type cloudflaredBlockingResolver struct {
	delegate CloudflaredCredentialResolver
	block    chan struct{}
	entered  chan struct{}
}

func (r *cloudflaredBlockingResolver) ResolveCloudflaredCredential(ctx context.Context, id string) ([]byte, error) {
	if r.block != nil {
		select {
		case r.entered <- struct{}{}:
		default:
		}
		select {
		case <-r.block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return r.delegate.ResolveCloudflaredCredential(ctx, id)
}
func TestCloudflaredGatewayRevocationAndCancelDuringNativePreparation(t *testing.T) {
	for _, revoke := range []bool{true, false} {
		t.Run(fmt.Sprint(revoke), func(t *testing.T) {
			g, p, resolver, draft := cloudflaredGatewayFixture(t)
			review, e := g.PreviewCloudflaredPreparation(context.Background(), p, draft)
			if e != nil {
				t.Fatal(e)
			}
			barrier := &cloudflaredBlockingResolver{delegate: resolver, block: make(chan struct{}), entered: make(chan struct{}, 1)}
			g.mu.Lock()
			g.cloudflared.credentials = barrier
			g.mu.Unlock()
			done := make(chan error, 1)
			go func() {
				_, e := g.ExecuteCloudflaredPreparation(context.Background(), p, review.ID, "k-"+strings.Repeat("e", 32))
				done <- e
			}()
			select {
			case <-barrier.entered:
			case <-time.After(3 * time.Second):
				t.Fatal("execute did not reach resolver outside lock")
			}
			if revoke {
				g.RevokeAccountSession(p)
			} else if e = g.CancelCloudflaredPreparation(p, review.ID); e != nil {
				t.Fatal(e)
			}
			close(barrier.block)
			select {
			case e = <-done:
				if e == nil {
					t.Fatal("revoked/cancelled approval committed")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("cancel did not join preparation")
			}
			g.mu.Lock()
			defer g.mu.Unlock()
			if g.state.Cloudflared != nil {
				t.Fatal("IO completion published after cancellation")
			}
			if len(g.cloudflared.plans) != 0 {
				t.Fatal("revoked/cancelled plan held approval queue")
			}
		})
	}
}
func TestCloudflaredGatewayPersistenceUncertaintyNeverStartsNativeRun(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(fmt.Sprint(after), func(t *testing.T) {
			g, p, _, draft := cloudflaredGatewayFixture(t)
			review, e := g.PreviewCloudflaredPreparation(context.Background(), p, draft)
			if e != nil {
				t.Fatal(e)
			}
			g.writer = &failingWriter{path: g.path, at: 1, after: after}
			j, e := g.ExecuteCloudflaredPreparation(context.Background(), p, review.ID, "k-"+strings.Repeat("f", 32))
			if e == nil || j.Status != "unknown" || j.Code != "persistence_uncertain" || !g.state.WriteBlocked {
				t.Fatal("uncertain config not fenced", j, e)
			}
			if len(g.cloudflared.plans) != 0 {
				t.Fatal("uncertain plan replayable")
			}
			disk, e := load(g.path)
			if e != nil {
				t.Fatal(e)
			}
			if (disk.Cloudflared != nil) != after {
				t.Fatal("wrong actual disk outcome")
			}
			if _, e = g.StartCloudflared(p, draft.Name); e == nil {
				t.Fatal("uncertain preparation enabled native run")
			}
		})
	}
}

func TestCloudflaredGatewayOtherOwnerCannotSeeReceiptAuditOrClaimConfiguration(t *testing.T) {
	g, p, job := cloudflaredPreparedStateFixture(t)
	verifier, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic other cloudflared identity")
	if e != nil {
		t.Fatal(e)
	}
	if e = g.applyIdentity(p.Actor, g.state.Identity.Version(), identity.Change{Operation: "create", Account: identity.Account{Username: "other-cloudflared-owner", DisplayName: "Other owner", Role: "owner"}, Verifier: verifier}); e != nil {
		t.Fatal(e)
	}
	other, e := g.AuthenticateIdentity("other-cloudflared-owner", "synthetic other cloudflared identity", "other-cloudflared-owner-session")
	if e != nil {
		t.Fatal(e)
	}
	state, e := g.CloudflaredStatus(other)
	if e != nil || len(state.Services) != 0 {
		t.Fatal("private prepared configuration leaked", state, e)
	}
	if _, e = g.CloudflaredReceipt(other, job.PlanID); e == nil {
		t.Fatal("other owner got private receipt")
	}
	public, e := g.PublicState(other)
	if e != nil {
		t.Fatal(e)
	}
	for _, j := range public.Jobs {
		if j.ID == job.ID {
			t.Fatal("other owner saw private preparation job")
		}
	}
	page, e := g.QueryAudit(other, AuditQuery{Action: cloudflaredPrepareOperation})
	if e != nil || len(page.Entries) != 0 {
		t.Fatal("other owner saw private audit", page, e)
	}
	export, e := g.ExportAllAuditAs(context.Background(), other, AuditFilter{Action: cloudflaredPrepareOperation}, "en", AuditExportMarkdown)
	if e != nil || strings.Contains(export.Content, cloudflaredPrepareOperation) {
		t.Fatal("private audit export leaked", e)
	}
	draft := CloudflaredDraft{Name: "prepared-tunnel", Version: g.state.Version, SourceService: "owned-http", TunnelID: cloudflaredSyntheticTunnel, Hostname: "owned-fixture.example"}
	if _, e = g.PreviewCloudflaredPreparation(context.Background(), other, draft); e == nil {
		t.Fatal("other owner implicitly claimed old namespace")
	}
}
