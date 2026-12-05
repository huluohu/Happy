package core

import (
	"context"
	"encoding/json"
	"happy.local/happy/internal/autoddnsmodel"
	"happy.local/happy/internal/ddnscloudflare"
	"strings"
	"testing"
	"time"
)

func autoManualFixture(t *testing.T) (*Gateway, Principal, *cloudflareOperationProbe) {
	t.Helper()
	g, _ := autoFormalGateway(t)
	p, e := g.AuthenticateIdentity("auto-owner", localSyntheticPassword, "manual-auto-test")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	c, e := LoadCloudflareDNSCredentials(dnsPrivateFile(t, dnsCredentialDocument("home-dns", dnsSyntheticZone, dnsSyntheticToken)))
	if e != nil {
		t.Fatal(e)
	}
	probe := &cloudflareOperationProbe{}
	c.state.mu.Lock()
	entry := c.state.entries["home-dns"]
	entry.client = probe
	c.state.entries["home-dns"] = entry
	c.state.mu.Unlock()
	t.Cleanup(c.Close)
	if e = g.ConfigureCloudflareDNS(c); e != nil {
		t.Fatal(e)
	}
	plan, e := g.Preview(p, cloudflareConfigSpec())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "manual-config"); e != nil {
		t.Fatal(e)
	}
	return g, p, probe
}
func autoManualInstall(t *testing.T, g *Gateway, prepared bool) {
	t.Helper()
	a, _, _, _ := autoPopulated(t, g, prepared)
	g.mu.Lock()
	_, e := g.commitAutoReplacementLocked(a)
	g.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
}
func TestAutoManualPreviewExistingFence(t *testing.T) {
	for _, prepared := range []bool{false, true} {
		t.Run(map[bool]string{false: "unknown", true: "prepared"}[prepared], func(t *testing.T) {
			g, p, probe := autoManualFixture(t)
			autoManualInstall(t, g, prepared)
			_, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true)
			if e == nil || e.Error() != "cloudflare_dns_unknown_fenced" {
				t.Errorf("expected target fence: %v", e)
			}
			if r, w := probe.counts(); r != 0 || w != 0 {
				t.Errorf("fenced target IO %d/%d", r, w)
			}
		})
	}
}
func TestAutoManualFenceAfterReview(t *testing.T) {
	g, p, probe := autoManualFixture(t)
	review, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true)
	if e != nil {
		t.Fatal(e)
	}
	version := g.state.Version
	autoManualInstall(t, g, false)
	before, _ := json.Marshal(g.state)
	_, e = g.ExecuteCloudflareDNS(context.Background(), p, review.ID, "manual-once", review.ID)
	if e == nil || e.Error() != "cloudflare_dns_unknown_fenced" {
		t.Errorf("execute must fence before consuming: %v", e)
	}
	after, _ := json.Marshal(g.state)
	if g.cloudflareDNS.plans[review.ID] == nil {
		t.Error("fenced admission consumed original approval")
	}
	if string(before) != string(after) || g.state.Version != version {
		t.Error("denial mutated state")
	}
	if r, w := probe.counts(); r != 1 || w != 0 {
		t.Errorf("unexpected IO %d/%d", r, w)
	}
}
func TestAutoManualFenceDuringPreviewRead(t *testing.T) {
	g, p, probe := autoManualFixture(t)
	a, _, _, _ := autoPopulated(t, g, false)
	probe.entered = make(chan struct{})
	probe.release = make(chan struct{})
	done := make(chan error, 1)
	go func() { _, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true); done <- e }()
	select {
	case <-probe.entered:
	case <-time.After(time.Second):
		t.Fatal("GET not entered")
	}
	autoManualPublishValidatedFixture(t, g, a)
	close(probe.release)
	select {
	case e := <-done:
		if e == nil || e.Error() != "cloudflare_dns_unknown_fenced" {
			t.Errorf("late GET published review: %v", e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("preview did not settle")
	}
	g.mu.Lock()
	n := len(g.cloudflareDNS.plans)
	g.mu.Unlock()
	if n != 0 {
		t.Error("fenced review retained")
	}
	if r, w := probe.counts(); r != 1 || w != 0 {
		t.Errorf("unexpected IO %d/%d", r, w)
	}
}

// This race fixture publishes a prevalidated private snapshot under the actual
// Gateway lock. It isolates admission ordering, NOT durable commit timing.
func autoManualPublishValidatedFixture(t *testing.T, g *Gateway, a *privateAutoDNS) {
	t.Helper()
	if _, e := decodeAutoDomain(a); e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	g.state.AutoDNS = a
	g.state.Schema = 36
	g.mu.Unlock()
}
func TestAutoManualTargetDomainMatrix(t *testing.T) {
	g, _ := autoFormalGateway(t)
	a, p, _, r := autoPopulated(t, g, false)
	for _, phase := range []string{"reserved", "observing"} {
		t.Run(phase, func(t *testing.T) {
			b := autoCopySlots(a)
			q := p
			run := r
			run.Phase = phase
			run.Status = "running"
			run.Code = "auto_" + phase
			run.FinishedAt = nil
			run.PatchPreparedAt = nil
			run.Observation = nil
			run.Before = nil
			run.After = nil
			run.IntentDigest = nil
			q.Counters.WritesTotal = 1
			q.Counters.LastPreparedSeq = 1
			b.Policies[0] = autoFixtureMeta(t, "policy", q, 8192)
			var e error
			b.Fences[0], e = autoddnsmodel.EncodeFenceSlot(nil)
			if e != nil {
				t.Fatal(e)
			}
			b.Runs[256], e = autoddnsmodel.EncodeRunSlot(&run)
			if e != nil {
				t.Fatal(e)
			}
			autoManualPublishValidatedFixture(t, g, b)
			g.mu.Lock()
			blocked := g.cloudflareDNSUnresolvedLocked(run.Target.ZoneID, run.Target.RecordID)
			otherRecord := g.cloudflareDNSUnresolvedLocked(run.Target.ZoneID, strings.Repeat("e", 32))
			otherZone := g.cloudflareDNSUnresolvedLocked(strings.Repeat("e", 32), run.Target.RecordID)
			known := g.cloudflareDNSUnresolvedLocked(run.Target.ZoneID, strings.Repeat("d", 32))
			g.mu.Unlock()
			if !blocked || otherRecord || otherZone || known {
				t.Fatalf("target scope mismatch blocked=%v otherRecord=%v otherZone=%v known=%v", blocked, otherRecord, otherZone, known)
			}
		})
	}
	g.mu.Lock()
	g.state.AutoDNS = &privateAutoDNS{}
	blocked := g.cloudflareDNSUnresolvedLocked(r.Target.ZoneID, r.Target.RecordID)
	g.state.AutoDNS = nil
	missingDomain := g.cloudflareDNSUnresolvedLocked(r.Target.ZoneID, r.Target.RecordID)
	g.state.Schema = 35
	legacy := g.cloudflareDNSUnresolvedLocked(r.Target.ZoneID, r.Target.RecordID)
	g.mu.Unlock()
	if !blocked || !missingDomain || legacy {
		t.Fatal("malformed must failclosed, old35 no-domain must remain allowed")
	}
}

func TestAutoManualExistingReceiptPrecedesNewFence(t *testing.T) {
	g, p, probe := autoManualFixture(t)
	probe.update = func(_ context.Context, r ddnscloudflare.Record, content string) (ddnscloudflare.Snapshot, error) {
		return ddnscloudflare.Snapshot{Record: r, Content: content}, nil
	}
	review, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true)
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.ExecuteCloudflareDNS(context.Background(), p, review.ID, "existing-key", review.ID)
	if e != nil {
		t.Fatal(e)
	}
	g.cloudflareDNS.workers.Wait()
	receipt, e := g.CloudflareDNSReceipt(p, review.ID, "existing-key")
	if e != nil || receipt.Status != "succeeded" {
		t.Fatal("positive prior receipt", receipt.Status, e)
	}
	autoManualInstall(t, g, false)
	again, e := g.ExecuteCloudflareDNS(context.Background(), p, review.ID, "existing-key", review.ID)
	if e != nil || again.ID != j.ID || again.Status != receipt.Status {
		t.Fatal("fence obscured prior receipt", e)
	}
	if r, w := probe.counts(); r != 1 || w != 1 {
		t.Fatalf("duplicate executed %d/%d", r, w)
	}
	forged := p
	forged.Session += "forged"
	if _, e = g.ExecuteCloudflareDNS(context.Background(), forged, review.ID, "existing-key", review.ID); e == nil {
		t.Fatal("receipt bypassed original authority")
	}
}
