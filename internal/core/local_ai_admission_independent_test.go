package core

import (
	"context"
	"happy.local/happy/internal/localai"
	"runtime"
	"strings"
	"testing"
	"time"
)

type independentAdmission interface {
	ExecuteLocalAIContext(context.Context, Principal, string, string, bool) (LocalAIStatus, error)
}

func independentAdmit(g *Gateway, ctx context.Context, p Principal, id string) (LocalAIStatus, error) {
	if v, ok := any(g).(independentAdmission); ok {
		return v.ExecuteLocalAIContext(ctx, p, id, "independent-admission-key", true)
	}
	return g.ExecuteLocalAI(p, id, "independent-admission-key", true)
}
func TestIndependentAIQueuedCancellationBeforeAdmission(t *testing.T) {
	g, p, f := independentAISetup(t)
	r, e := g.PreviewLocalAI(p, LocalAIDraft{Question: "owned queued cancellation", ServiceNames: []string{}})
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g.mu.Lock()
	done := make(chan error, 1)
	go func() { _, e := independentAdmit(g, ctx, p, r.ID); done <- e }()
	observed := false
	until := time.Now().Add(time.Second)
	for time.Now().Before(until) {
		b := make([]byte, 1<<20)
		n := runtime.Stack(b, true)
		for _, stack := range strings.Split(string(b[:n]), "\n\n") {
			if strings.Contains(stack, "independentAdmit") && strings.Contains(stack, "ExecuteLocalAI") && (strings.Contains(stack, "Mutex).Lock") || strings.Contains(stack, "lockSlow")) {
				observed = true
				break
			}
		}
		if observed {
			break
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	g.mu.Unlock()
	if !observed {
		t.Fatal("fixture did not observe execute waiting on gateway mutex")
	}
	select {
	case e = <-done:
		if e == nil {
			t.Error("cancellation during confirmed mutex wait still admitted job")
		}
	case <-time.After(time.Second):
		t.Fatal("execute did not return")
	}
	cap, e := g.LocalAICapability(p)
	if e != nil {
		t.Fatal(e)
	}
	if cap.Budget.Remaining != 6 {
		t.Errorf("queued canceled admission consumed budget: %d", cap.Budget.Remaining)
	}
	if e = g.CancelLocalAIReview(p, r.ID); e != nil {
		t.Errorf("queued canceled admission consumed review: %v", e)
	}
	select {
	case got := <-f.input:
		t.Errorf("queued canceled job dispatched prompt: %q", got)
	default:
	}
}

type independentDeadlineEngine struct{ deadlines chan time.Time }

func (*independentDeadlineEngine) Descriptor() localai.Descriptor {
	return (&localai.Runner{}).Descriptor()
}
func (f *independentDeadlineEngine) Ask(ctx context.Context, _ string) (localai.Result, error) {
	d, _ := ctx.Deadline()
	f.deadlines <- d
	<-ctx.Done()
	return localai.Result{}, localai.ErrCancelled
}
func (*independentDeadlineEngine) Close(context.Context) error { return nil }
func TestIndependentAIJobDeadlineCannotOutliveAuthority(t *testing.T) {
	g, p := credentialGateway(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	f := &independentDeadlineEngine{make(chan time.Time, 1)}
	g.initLocalAI(f)
	g.mu.Lock()
	limit := g.now().Add(3 * time.Second)
	p.authority.expires = limit
	g.mu.Unlock()
	r, e := g.PreviewLocalAI(p, LocalAIDraft{Question: "owned deadline capture", ServiceNames: []string{}})
	if e != nil {
		t.Fatal(e)
	}
	_, e = g.ExecuteLocalAI(p, r.ID, "independent-deadline-key", true)
	if e != nil {
		t.Fatal(e)
	}
	select {
	case d := <-f.deadlines:
		if d.IsZero() || d.After(limit) {
			t.Errorf("inference deadline %v exceeds authority %v", d, limit)
		}
	case <-time.After(time.Second):
		t.Fatal("no engine deadline captured")
	}
	g.Close()
}
