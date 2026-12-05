package core

import (
	"context"
	"fmt"
	"happy.local/happy/internal/ddnscloudflare"
	"sync/atomic"
	"testing"
	"time"
)

type independentCFReadProbe struct {
	calls   atomic.Int32
	entered chan context.Context
	release chan struct{}
}

func (p *independentCFReadProbe) Read(ctx context.Context, r ddnscloudflare.Record) (ddnscloudflare.Snapshot, error) {
	p.calls.Add(1)
	p.entered <- ctx
	select {
	case <-p.release:
	case <-ctx.Done():
		return ddnscloudflare.Snapshot{}, ctx.Err()
	}
	return ddnscloudflare.Snapshot{Record: r, Content: "192.0.2.1"}, nil
}
func (p *independentCFReadProbe) Update(context.Context, ddnscloudflare.Record, string) (ddnscloudflare.Snapshot, error) {
	panic("preview must never write")
}
func (p *independentCFReadProbe) CloseIdleConnections() {}
func independentCFProbe(g *Gateway) *independentCFReadProbe {
	p := &independentCFReadProbe{entered: make(chan context.Context, 4), release: make(chan struct{})}
	c := g.cloudflareDNS.credentials
	c.state.mu.Lock()
	e := c.state.entries["home-dns"]
	e.client = p
	c.state.entries["home-dns"] = e
	c.state.mu.Unlock()
	return p
}
func independentCFEntered(t *testing.T, p *independentCFReadProbe) context.Context {
	t.Helper()
	select {
	case c := <-p.entered:
		return c
	case <-time.After(time.Second):
		t.Fatal("read did not enter")
		return nil
	}
}
func independentCFDone(t *testing.T, c <-chan error) error {
	t.Helper()
	select {
	case e := <-c:
		return e
	case <-time.After(time.Second):
		t.Fatal("preview did not finish")
		return nil
	}
}
func TestIndependentCloudflarePreviewConcurrentReadBudget(t *testing.T) {
	g, owner, _ := cloudflareOperationFixture(t)
	p := independentCFProbe(g)
	defer close(p.release)
	done := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { _, e := g.PreviewCloudflareDNS(context.Background(), owner, "cloud-home", true); done <- e }()
		independentCFEntered(t, p)
	}
	if _, e := g.PreviewCloudflareDNS(context.Background(), owner, "cloud-home", true); e == nil {
		t.Fatal("third concurrent GET accepted")
	}
	if p.calls.Load() != 2 {
		t.Fatal("read limit exceeded")
	}
	g.RevokeAccountSession(owner)
	for i := 0; i < 2; i++ {
		if independentCFDone(t, done) == nil {
			t.Fatal("revoked read produced review")
		}
	}
	if len(g.cloudflareDNS.plans) != 0 {
		t.Fatal("revoked approvals retained")
	}
}
func TestIndependentCloudflarePreviewReturnBinding(t *testing.T) {
	for _, kind := range []string{"config", "capacity", "custody"} {
		t.Run(kind, func(t *testing.T) {
			g, owner, _ := cloudflareOperationFixture(t)
			p := independentCFProbe(g)
			done := make(chan error, 1)
			go func() { _, e := g.PreviewCloudflareDNS(context.Background(), owner, "cloud-home", true); done <- e }()
			ctx := independentCFEntered(t, p)
			var closed chan struct{}
			switch kind {
			case "config":
				s := cloudflareConfigSpec()
				s.Enabled = false
				plan, e := g.Preview(owner, s)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = g.Execute(owner, plan.ID, "independent-disable"); e != nil {
					t.Fatal(e)
				}
			case "capacity":
				g.mu.Lock()
				for len(g.plans) < 256 {
					id := fmt.Sprintf("reserved-%d", len(g.plans))
					g.plans[id] = Plan{ID: id, Expires: g.now().Add(time.Minute)}
				}
				g.mu.Unlock()
			case "custody":
				closed = make(chan struct{})
				go func() { g.cloudflareDNS.credentials.Close(); close(closed) }()
				select {
				case <-ctx.Done():
				case <-time.After(time.Second):
					t.Fatal("custody did not cancel active read")
				}
			}
			close(p.release)
			if independentCFDone(t, done) == nil {
				t.Fatal("stale/full/closed read returned approval")
			}
			if len(g.cloudflareDNS.plans) != 0 {
				t.Fatal("stale approval retained")
			}
			if closed != nil {
				select {
				case <-closed:
				case <-time.After(time.Second):
					t.Fatal("custody Close failed to join")
				}
			}
			if p.calls.Load() != 1 {
				t.Fatal("read retried")
			}
		})
	}
}
func TestIndependentCloudflareReviewCannotUseGenericExecute(t *testing.T) {
	g, p, probe := cloudflareOperationFixture(t)
	review, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true)
	if e != nil {
		t.Fatal(e)
	}
	jobs, version := len(g.state.Jobs), g.state.Version
	if _, e = g.Execute(p, review.ID, "independent-wrong-family"); e == nil {
		t.Fatal("preview gained generic execute authority")
	}
	if len(g.state.Jobs) != jobs || g.state.Version != version {
		t.Fatal("wrong family wrote state")
	}
	if r, w := probe.counts(); r != 1 || w != 0 {
		t.Fatal("generic path performed provider action")
	}
}
