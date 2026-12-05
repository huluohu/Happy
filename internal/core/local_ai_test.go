package core

import (
	"context"
	"happy.local/happy/internal/localai"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type localAITestEngine struct {
	calls   atomic.Int32
	started chan struct{}
	release chan struct{}
}

func (f *localAITestEngine) Descriptor() localai.Descriptor { return (&localai.Runner{}).Descriptor() }
func (f *localAITestEngine) Ask(ctx context.Context, s string) (localai.Result, error) {
	f.calls.Add(1)
	select {
	case f.started <- struct{}{}:
	default:
	}
	select {
	case <-f.release:
		return localai.Result{Text: "synthetic fixture result", Finish: "unspecified", ModelID: f.Descriptor().ID}, nil
	case <-ctx.Done():
		return localai.Result{}, localai.ErrCancelled
	}
}
func (f *localAITestEngine) Close(context.Context) error { return nil }
func localAIFixture(t *testing.T) (*Gateway, Principal, *localAITestEngine) {
	g, p := credentialGateway(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	f := &localAITestEngine{started: make(chan struct{}, 1), release: make(chan struct{})}
	g.initLocalAI(f)
	return g, p, f
}
func TestLocalAIFormalIssuedOwnerAndDefaultUnavailable(t *testing.T) {
	g, p := credentialGateway(t)
	if _, e := g.LocalAICapability(p); e == nil {
		t.Fatal("unissued authority admitted")
	}
	g.IssueManagementSession(p)
	c, e := g.LocalAICapability(p)
	if e != nil || c.Available {
		t.Fatal("default installed")
	}
	if _, e = g.PreviewLocalAI(p, LocalAIDraft{Question: "hello", ServiceNames: []string{}}); e == nil {
		t.Fatal("unavailable inferred")
	}
}
func TestLocalAIConsentIdempotencyAndCancel(t *testing.T) {
	g, p, f := localAIFixture(t)
	plan, e := g.PreviewLocalAI(p, LocalAIDraft{Question: "hello", ServiceNames: []string{}})
	if e != nil {
		t.Fatal(e)
	}
	if len(plan.Evidence) != 0 || plan.InputText != "hello" {
		t.Fatal("implicit evidence")
	}
	j, e := g.ExecuteLocalAI(p, plan.ID, "0123456789abcdef0123456789abcdef", true)
	if e != nil {
		t.Fatal(e)
	}
	again, e := g.ExecuteLocalAI(p, plan.ID, "0123456789abcdef0123456789abcdef", true)
	if e != nil || again.JobID != j.JobID {
		t.Fatal("lost response repeated")
	}
	<-f.started
	if f.calls.Load() != 1 {
		t.Fatal("duplicate inference")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	v, e := g.CancelLocalAI(ctx, p, j.JobID)
	if e != nil || v.Status != "cancelled" {
		t.Fatal("cancel did not join")
	}
	result, e := g.LocalAIResult(p, j.JobID)
	if e != nil || result.Text != "" {
		t.Fatal("cancel exposed text")
	}
}
func TestLocalAIRevocationImmediatelyDeniesResult(t *testing.T) {
	g, p, f := localAIFixture(t)
	plan, e := g.PreviewLocalAI(p, LocalAIDraft{Question: "hello", ServiceNames: []string{}})
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.ExecuteLocalAI(p, plan.ID, "0123456789abcdef0123456789abcdef", true)
	if e != nil {
		t.Fatal(e)
	}
	<-f.started
	g.RevokeAccountSession(p)
	if _, e = g.LocalAIResult(p, j.JobID); e == nil {
		t.Fatal("revoked result readable")
	}
	if _, e = g.PreviewLocalAI(p, LocalAIDraft{Question: "again", ServiceNames: []string{}}); e == nil {
		t.Fatal("revoked query admitted")
	}
	g.Close()
}

func TestLocalAIInstallationPublicationUsesGatewayLock(t *testing.T) {
	g, _ := credentialGateway(t)
	f := &localAITestEngine{started: make(chan struct{}, 1), release: make(chan struct{})}
	g.mu.Lock()
	started, done := make(chan struct{}), make(chan struct{})
	go func() { close(started); g.initLocalAI(f); close(done) }()
	<-started
	select {
	case <-done:
		g.mu.Unlock()
		t.Fatal("installation published outside gateway lock")
	case <-time.After(30 * time.Millisecond):
	}
	g.mu.Unlock()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("installation did not finish after unlock")
	}
}

func TestLocalAIWAFPublicationRetiresWithoutWaiting(t *testing.T) {
	g, p, s, _ := wafGatewayFixture(t)
	if !p.authority.issued {
		t.Fatal("WAF fixture must already have issued owner")
	}
	f := &localAITestEngine{started: make(chan struct{}, 1), release: make(chan struct{})}
	// Deliberately no periodic watcher: this proves the actual publication hook,
	// not a racing timer eventually noticing the changed version.
	g.mu.Lock()
	g.localAI = &localAIController{engine: f, plans: map[string]*localAIApproval{}, jobs: map[string]*localAIJob{}, cancel: func() {}}
	g.mu.Unlock()
	plan, e := g.PreviewLocalAI(p, LocalAIDraft{Question: "hello", ServiceNames: []string{}})
	if e != nil {
		t.Fatal(e)
	}
	job, e := g.ExecuteLocalAI(p, plan.ID, "0123456789abcdef0123456789abcdef", true)
	if e != nil {
		t.Fatal(e)
	}
	<-f.started
	wafApply(t, g, p, s, wafTestPolicy(), "local-ai-publication")
	g.mu.Lock()
	retired := g.localAI.jobs[job.JobID].retired
	g.mu.Unlock()
	if !retired {
		t.Fatal("WAF publication returned before AI context was retired")
	}
	if _, e = g.LocalAIResult(p, job.JobID); e == nil {
		t.Fatal("old-context result exposed")
	}
}

func TestLocalAIRollingBudgetAndOriginalSession(t *testing.T) {
	g, p, f := localAIFixture(t)
	close(f.release)
	var last LocalAIStatus
	for i := 0; i < 6; i++ {
		plan, e := g.PreviewLocalAI(p, LocalAIDraft{Question: "private query sentinel", ServiceNames: []string{}})
		if e != nil {
			t.Fatal(e)
		}
		last, e = g.ExecuteLocalAI(p, plan.ID, "0123456789abcdef0123456789abcdef", true)
		if e != nil {
			t.Fatal(e)
		}
		g.mu.Lock()
		done := g.localAI.jobs[last.JobID].done
		g.mu.Unlock()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("query did not join")
		}
	}
	plan, e := g.PreviewLocalAI(p, LocalAIDraft{Question: "seventh", ServiceNames: []string{}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteLocalAI(p, plan.ID, "0123456789abcdef0123456789abcdef", true); e == nil || e.Error() != "rate_limited" {
		t.Fatal("rolling budget not enforced")
	}
	other, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "different-ai-session")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(other); e != nil {
		t.Fatal(e)
	}
	if _, e = g.LocalAIResult(other, last.JobID); e == nil {
		t.Fatal("same actor different session read result")
	}
	g.mu.Lock()
	later := g.now().Add(5*time.Minute + time.Second)
	g.now = func() time.Time { return later }
	g.mu.Unlock()
	cap, e := g.LocalAICapability(p)
	if e != nil || cap.Budget.Remaining != 6 {
		t.Fatal("budget did not recover")
	}
	if _, e = g.LocalAIResult(p, last.JobID); e == nil {
		t.Fatal("expired result retained")
	}
	if f.calls.Load() != 6 {
		t.Fatal("rejected query inferred")
	}
}
func TestLocalAISelectedEvidenceIsMinimalAndBound(t *testing.T) {
	g, p, _ := localAIFixture(t)
	s := Spec{Name: "ai-sample", Kind: "tcp", Listen: "127.0.0.1:19771", Target: "127.0.0.1:19772", Enabled: false}
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "ai-service-fixture"); e != nil {
		t.Fatal(e)
	}
	review, e := g.PreviewLocalAI(p, LocalAIDraft{Question: "What is its state?", ServiceNames: []string{s.Name}})
	if e != nil {
		t.Fatal(e)
	}
	if len(review.Evidence) != 1 || review.Evidence[0].Name != s.Name || review.Evidence[0].State != "stopped" {
		t.Fatal("wrong evidence")
	}
	if strings.Contains(review.InputText, s.Target) || strings.Contains(review.InputText, s.Listen) {
		t.Fatal("unselected sensitive fields attached")
	}
	g.mu.Lock()
	g.runtime[s.Name] = "listening"
	g.mu.Unlock()
	if _, e = g.ExecuteLocalAI(p, review.ID, "0123456789abcdef0123456789abcdef", true); e == nil {
		t.Fatal("changed reviewed evidence accepted")
	}
}
