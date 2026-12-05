package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"happy.local/happy/internal/ddnscloudflare"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type cloudflareOperationProbe struct {
	current       string
	update        func(context.Context, ddnscloudflare.Record, string) (ddnscloudflare.Snapshot, error)
	mu            sync.Mutex
	reads, writes int
	entered       chan struct{}
	release       chan struct{}
}

func (p *cloudflareOperationProbe) Read(ctx context.Context, r ddnscloudflare.Record) (ddnscloudflare.Snapshot, error) {
	p.mu.Lock()
	p.reads++
	entered, release := p.entered, p.release
	current := p.current
	if current == "" {
		current = "192.0.2.1"
	}
	p.mu.Unlock()
	if entered != nil {
		close(entered)
	}
	if release != nil {
		select {
		case <-release:
		case <-ctx.Done():
			return ddnscloudflare.Snapshot{}, ctx.Err()
		}
	}
	return ddnscloudflare.Snapshot{Record: r, Content: current}, nil
}
func (p *cloudflareOperationProbe) Update(ctx context.Context, r ddnscloudflare.Record, content string) (ddnscloudflare.Snapshot, error) {
	p.mu.Lock()
	p.writes++
	call := p.update
	p.mu.Unlock()
	if call != nil {
		return call(ctx, r, content)
	}
	return ddnscloudflare.Snapshot{}, errors.New("test-unexpected-update")
}
func (*cloudflareOperationProbe) CloseIdleConnections() {}
func (p *cloudflareOperationProbe) counts() (int, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.reads, p.writes
}
func cloudflareOperationFixture(t *testing.T) (*Gateway, Principal, *cloudflareOperationProbe) {
	t.Helper()
	g, p := profileGateway(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(localPrivateDir(t), "cloudflare.json")
	raw := `{"version":"cloudflare-token-v1","credentials":[{"ref":"home-dns","zoneId":"` + strings.Repeat("a", 32) + `","token":"synthetic-token-only"}]}`
	if e := os.WriteFile(path, []byte(raw), 0600); e != nil {
		t.Fatal(e)
	}
	c, e := LoadCloudflareDNSCredentials(path)
	if e != nil {
		t.Fatal(e)
	}
	probe := &cloudflareOperationProbe{}
	c.state.mu.Lock()
	entry := c.state.entries["home-dns"]
	entry.client = probe
	c.state.entries["home-dns"] = entry
	c.state.mu.Unlock()
	t.Cleanup(func() { g.Close(); c.Close() })
	if e := g.ConfigureCloudflareDNS(c); e != nil {
		t.Fatal("private installation", e)
	}
	plan, e := g.Preview(p, cloudflareConfigSpec())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "cloud-config"); e != nil {
		t.Fatal(e)
	}
	if r, w := probe.counts(); r != 0 || w != 0 {
		t.Fatal("configuration caused remote IO")
	}
	return g, p, probe
}
func TestCloudflareDNSExplicitOwnerReadPreview(t *testing.T) {
	g, p, probe := cloudflareOperationFixture(t)
	version := g.state.Version
	jobs := len(g.state.Jobs)
	if _, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", false); e == nil {
		t.Fatal("missing GET consent accepted")
	}
	forged := Principal{Role: "owner", Actor: p.Actor, Session: p.Session}
	if _, e := g.PreviewCloudflareDNS(context.Background(), forged, "cloud-home", true); e == nil {
		t.Fatal("forged read authority")
	}
	if r, w := probe.counts(); r != 0 || w != 0 {
		t.Fatal("denied request caused IO")
	}
	plan, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true)
	if e != nil {
		t.Fatal("explicit issued-owner GET", e)
	}
	if plan.Operation != cloudflareDNSUpdateOperation || len(plan.ID) != 48 || len(plan.Digest) != 64 || plan.Version != version || plan.Before != "192.0.2.1" || plan.After != "192.0.2.2" || plan.NoOp || plan.ExternalCAS || plan.Origin != "https://api.cloudflare.com" || !plan.Expires.After(g.now()) || plan.Expires.After(g.now().Add(120*time.Second)) {
		t.Fatal("inexact public review", plan)
	}
	if r, w := probe.counts(); r != 1 || w != 0 {
		t.Fatal("preview not exactly one GET", r, w)
	}
	if g.state.Version != version || len(g.state.Jobs) != jobs {
		t.Fatal("read created durable execution")
	}
	b, _ := json.Marshal(plan)
	for _, secret := range []string{"synthetic-token-only", p.Session, "127.0.0.1"} {
		if strings.Contains(string(b), secret) {
			t.Fatal("private preview output")
		}
	}
}
func TestCloudflareDNSPreviewRevalidatesAfterRead(t *testing.T) {
	g, p, probe := cloudflareOperationFixture(t)
	probe.entered = make(chan struct{})
	probe.release = make(chan struct{})
	done := make(chan error, 1)
	go func() { _, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true); done <- e }()
	select {
	case <-probe.entered:
	case e := <-done:
		t.Fatal("valid read never started", e)
	case <-time.After(time.Second):
		t.Fatal("GET not started")
	}
	revoke := make(chan struct{})
	go func() { g.RevokeAccountSession(p); close(revoke) }()
	select {
	case <-revoke:
	case <-time.After(time.Second):
		close(probe.release)
		t.Fatal("network read held Gateway lock")
	}
	close(probe.release)
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("revoked reader received actionable preview")
		}
	case <-time.After(time.Second):
		t.Fatal("preview did not return")
	}
	if r, w := probe.counts(); r != 1 || w != 0 {
		t.Fatal("read retried or mutated", r, w)
	}
}

func TestCloudflareDNSPreviewCancellationAndCapacity(t *testing.T) {
	g, p, probe := cloudflareOperationFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := g.PreviewCloudflareDNS(ctx, p, "cloud-home", true); e == nil {
		t.Fatal("cancel accepted")
	}
	for i := 0; i < 256; i++ {
		g.plans[fmt.Sprint(i)] = Plan{Expires: g.now().Add(time.Minute)}
	}
	if _, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true); e == nil {
		t.Fatal("quota bypass")
	}
	if r, w := probe.counts(); r != 0 || w != 0 {
		t.Fatal("denial performed IO")
	}
}
func TestCloudflareDNSPreviewCloseJoins(t *testing.T) {
	g, p, probe := cloudflareOperationFixture(t)
	probe.entered = make(chan struct{})
	probe.release = make(chan struct{})
	done := make(chan error, 1)
	go func() { _, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true); done <- e }()
	select {
	case <-probe.entered:
	case <-time.After(time.Second):
		t.Fatal("read not entered")
	}
	closed := make(chan struct{})
	go func() { g.Close(); close(closed) }()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("closed preview issued")
		}
	case <-time.After(time.Second):
		t.Fatal("read not cancelled")
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close not joined")
	}
	if len(g.cloudflareDNS.plans) != 0 {
		t.Fatal("approval retained")
	}
}
func TestCloudflareDNSTask1PublicDTO(t *testing.T) {
	g, p, _ := cloudflareOperationFixture(t)
	s, e := g.Snapshot(p)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := json.MarshalIndent(s, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	if s.Schema != 35 || len(s.Services) != 1 || s.Services[0].CloudflareDNS == nil || s.Runtime["cloud-home"] != "ddns_cloudflare_locked" {
		t.Fatal("unexpected public projection")
	}
	for _, secret := range []string{"synthetic-token-only", p.Session} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("private public DTO")
		}
	}
	if path := os.Getenv("HAPPY_OWNED_DTO_OUTPUT"); path != "" {
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
}
