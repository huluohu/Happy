package core

import (
	"context"
	"encoding/json"
	"happy.local/happy/internal/ddnscloudflare"
	"os"
	"path/filepath"
	"testing"
)

// Public operations create accounts/history. Only the inert auto domain and
// provider response are fixtures; this does not mint sustained authority.
func TestAutoDNSUnifiedOpenAndPublicCapture(t *testing.T) {
	g, p, probe := autoManualFixture(t)
	g.accountPolicy = localPolicy(t)
	for _, role := range []string{"viewer", "owner"} {
		name := "wire-" + role
		ap, e := g.PreviewAccountCredential(p, AccountDraft{Operation: "create", Username: name, DisplayName: name, Role: role, Scoped: true, ServiceNames: []string{"cloud-home"}}, localSyntheticPassword, newSyntheticSecret)
		if e != nil {
			t.Fatal("account preview", e)
		}
		if _, e = g.ExecuteAccountChange(p, ap.ID, "create-"+name); e != nil {
			t.Fatal("account commit", e)
		}
	}
	var e error
	p, e = g.AuthenticateIdentity("auto-owner", localSyntheticPassword, "unified-owner")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	aud := "http://127.0.0.1:16666/api/mcp/read"
	mp, e := g.PreviewMCPGrant(p, MCPGrantRequest{Version: g.state.Version, Names: []string{"cloud-home"}, TTLSeconds: 60}, aud)
	if e != nil {
		t.Fatal("mcp preview", e)
	}
	outcome, e := g.ExecuteMCPGrant(p, mp.ID, "unified-mcp", aud)
	if e != nil {
		t.Fatal("mcp execute", e)
	}
	if outcome.Secret.Take() == "" {
		t.Fatal("missing one-time MCP secret")
	}
	review, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true)
	if e != nil {
		t.Fatal(e)
	}
	probe.update = func(_ context.Context, r ddnscloudflare.Record, c string) (ddnscloudflare.Snapshot, error) {
		return ddnscloudflare.Snapshot{Record: r, Content: c}, nil
	}
	if _, e = g.ExecuteCloudflareDNS(context.Background(), p, review.ID, "unified-cf", review.ID); e != nil {
		t.Fatal(e)
	}
	if j := waitCloudflareReceipt(t, g, p, review.ID, "unified-cf"); j.Status != "succeeded" {
		t.Fatal("CF not verified")
	}
	autoManualInstall(t, g, true)
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal("actual unified Open", e)
	}
	defer reopened.Close()
	view, e := decodeAutoDomain(reopened.state.AutoDNS)
	if e != nil {
		t.Fatal(e)
	}
	if len(view.active) != 0 {
		t.Fatal("Open retained active work")
	}
	c, e := LoadCloudflareDNSCredentials(dnsPrivateFile(t, dnsCredentialDocument("home-dns", dnsSyntheticZone, dnsSyntheticToken)))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	blockedProbe := &cloudflareOperationProbe{}
	c.state.mu.Lock()
	entry := c.state.entries["home-dns"]
	entry.client = blockedProbe
	c.state.entries["home-dns"] = entry
	c.state.mu.Unlock()
	if e = reopened.ConfigureCloudflareDNS(c); e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		name, secret string
		owner        bool
	}{{"auto-owner", localSyntheticPassword, true}, {"wire-viewer", newSyntheticSecret, false}, {"wire-owner", newSyntheticSecret, false}} {
		q, err := reopened.AuthenticateIdentity(tc.name, tc.secret, "unified-"+tc.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = reopened.IssueManagementSession(q); err != nil {
			t.Fatal(err)
		}
		reopened.mu.Lock()
		err = reopened.autoDNSPasswordOwnerLocked(q)
		reopened.mu.Unlock()
		if (err == nil) != tc.owner {
			t.Fatal("password owner source scope")
		}
		if tc.owner {
			_, err = reopened.PreviewCloudflareDNS(context.Background(), q, "cloud-home", true)
			if err == nil || err.Error() != "cloudflare_dns_unknown_fenced" {
				t.Fatal("Open/manual fence", err)
			}
		}
		state, err := reopened.PublicState(q)
		if err != nil {
			t.Fatal(err)
		}
		hasMCP, hasCF := false, false
		for _, j := range state.Jobs {
			hasMCP = hasMCP || j.MCPGrant != nil
			hasCF = hasCF || j.CloudflareDNS != nil
		}
		if state.Schema != 36 || hasMCP != tc.owner || !hasCF {
			t.Fatalf("projection schema=%d MCP=%v CF=%v", state.Schema, hasMCP, hasCF)
		}
	}
	if r, w := blockedProbe.counts(); r != 0 || w != 0 {
		t.Fatal("fenced provider invoked")
	}
	// Private temporary handoff, excluded from public evidence and removed by runner.
	if dst := os.Getenv("HAPPY_AUTO_PRIVATE_CAPTURE"); dst != "" {
		reopened.mu.Lock()
		raw, err := json.Marshal(reopened.state)
		reopened.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if err = os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(dst, raw, 0600); err != nil {
			t.Fatal(err)
		}
		marker, err := os.ReadFile(path + ".identity-required")
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(dst+".identity-required", marker, 0600); err != nil {
			t.Fatal(err)
		}

	}
}
