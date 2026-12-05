package core

import (
	"context"
	"encoding/json"
	"happy.local/happy/internal/ddnscloudflare"
	"os"
	"strings"
	"testing"
	"time"
)

func waitCloudflareReceipt(t *testing.T, g *Gateway, p Principal, plan, key string) Job {
	t.Helper()
	until := time.Now().Add(time.Second)
	for time.Now().Before(until) {
		j, e := g.CloudflareDNSReceipt(p, plan, key)
		if e != nil {
			t.Fatal(e)
		}
		if j.Status != "running" {
			return j
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("receipt did not settle")
	return Job{}
}
func TestCloudflareDNSOwnerDescriptor(t *testing.T) {
	g, p, probe := cloudflareOperationFixture(t)
	if e := g.CheckCloudflareDNSOwner(p); e != nil {
		t.Fatal("issued owner", e)
	}
	d, e := g.CloudflareDNSDescriptor(p)
	if e != nil || !d.Available || d.Provider != "cloudflare-v1" || d.MaxConcurrent != 2 || len(d.Credentials) != 1 || d.Credentials[0].Ref != "home-dns" {
		t.Fatal("installed descriptor", e)
	}
	forged := Principal{Role: "owner", Actor: p.Actor, Session: p.Session}
	if g.CheckCloudflareDNSOwner(forged) == nil {
		t.Fatal("forged owner")
	}
	if _, e = g.CloudflareDNSDescriptor(forged); e == nil {
		t.Fatal("descriptor leaked to forged owner")
	}
	if r, w := probe.counts(); r != 0 || w != 0 {
		t.Fatal("descriptor performed IO")
	}
	plain, owner := profileGateway(t)
	defer plain.Close()
	if _, e = plain.IssueManagementSession(owner); e != nil {
		t.Fatal(e)
	}
	d, e = plain.CloudflareDNSDescriptor(owner)
	if e != nil || d.Available || d.Credentials == nil || len(d.Credentials) != 0 {
		t.Fatal("default-off descriptor", e)
	}
}
func TestCloudflareDNSCurrentMatchDoesNotClearUnknown(t *testing.T) {
	g, p, probe := cloudflareOperationFixture(t)
	review, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteCloudflareDNS(context.Background(), p, review.ID, "unknown-read-current", review.ID); e != nil {
		t.Fatal(e)
	}
	j := waitCloudflareReceipt(t, g, p, review.ID, "unknown-read-current")
	if j.Status != "unknown" {
		t.Fatal("fixture not unknown")
	}
	if _, e = g.ReadCurrentCloudflareDNS(context.Background(), p, j.ID, false); e == nil {
		t.Fatal("missing read consent")
	}
	probe.mu.Lock()
	probe.current = "192.0.2.2"
	probe.mu.Unlock()
	observed, e := g.ReadCurrentCloudflareDNS(context.Background(), p, j.ID, true)
	if e != nil {
		t.Fatal("explicit read-current", e)
	}
	if observed.JobID != j.ID || !observed.MatchesTarget || observed.Content != "192.0.2.2" || observed.OperationStatus != "unknown" || observed.HistoricalOutcome != "unknown" || observed.ObservedAt.Location().String() != "UTC" {
		t.Fatal("readback laundered history")
	}
	again, e := g.CloudflareDNSReceipt(p, review.ID, "unknown-read-current")
	if e != nil || again.Status != "unknown" {
		t.Fatal("receipt mutated", e)
	}
	if _, e = g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true); e == nil {
		t.Fatal("readback unlocked unknown target")
	}
	if r, w := probe.counts(); r != 2 || w != 1 {
		t.Fatal("unexpected remote calls", r, w)
	}
}
func TestCloudflareDNSPublicStateAndAuditPreserveTypedEvidence(t *testing.T) {
	g, p, probe := cloudflareOperationFixture(t)
	review, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true)
	if e != nil {
		t.Fatal(e)
	}
	probe.update = func(ctx context.Context, r ddnscloudflare.Record, c string) (ddnscloudflare.Snapshot, error) {
		return ddnscloudflare.Snapshot{Record: r, Content: c}, nil
	}
	if _, e = g.ExecuteCloudflareDNS(context.Background(), p, review.ID, "public-state", review.ID); e != nil {
		t.Fatal(e)
	}
	j := waitCloudflareReceipt(t, g, p, review.ID, "public-state")
	state, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, v := range state.Jobs {
		if v.ID == j.ID {
			found = true
			if v.Operation != cloudflareDNSUpdateOperation || v.CloudflareDNS == nil || v.Code != "ddns_provider_response_verified" || v.Actor == p.Actor {
				t.Error("public state erased/misprojected typed job")
			}
			raw, _ := json.Marshal(v)
			var decoded Job
			if json.Unmarshal(raw, &decoded) != nil {
				t.Error("public job is no longer decodable")
			}
		}
	}
	if !found {
		t.Fatal("missing public job")
	}
	audit, e := g.QueryAudit(p, AuditQuery{Limit: 100, Action: cloudflareDNSUpdateOperation})
	if e != nil {
		t.Error("typed audit action unavailable", e)
	} else if len(audit.Entries) != 2 {
		t.Error("typed lifecycle not queryable")
	}
	if path := os.Getenv("HAPPY_OWNED_CF_PUBLIC_EXECUTION_DTO"); path != "" {
		raw, _ := json.MarshalIndent(struct {
			Review  CloudflareDNSReview `json:"review"`
			Receipt Job                 `json:"receipt"`
			State   State               `json:"state"`
			Audit   AuditPage           `json:"audit"`
		}{review, j, state, audit}, "", "  ")
		for _, secret := range []string{"synthetic-token-only", p.Session} {
			if strings.Contains(string(raw), secret) {
				t.Fatal("private DTO")
			}
		}
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
}
