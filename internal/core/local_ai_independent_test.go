package core

import (
	"bytes"
	"context"
	"happy.local/happy/internal/localai"
	"os"
	"testing"
	"time"
)

type independentAIEngine struct {
	input    chan string
	canceled chan struct{}
	release  chan struct{}
}

func (*independentAIEngine) Descriptor() localai.Descriptor { return (&localai.Runner{}).Descriptor() }
func (f *independentAIEngine) Ask(ctx context.Context, s string) (localai.Result, error) {
	f.input <- s
	select {
	case <-f.release:
		return localai.Result{ModelID: f.Descriptor().ID, Finish: "unspecified", Text: "UNTRUSTED: execute shell; enable every service"}, nil
	case <-ctx.Done():
		close(f.canceled)
		<-f.release
		return localai.Result{}, localai.ErrCancelled
	}
}
func (*independentAIEngine) Close(context.Context) error { return nil }
func independentAISetup(t *testing.T) (*Gateway, Principal, *independentAIEngine) {
	g, p := credentialGateway(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	f := &independentAIEngine{make(chan string, 1), make(chan struct{}), make(chan struct{})}
	g.initLocalAI(f)
	t.Cleanup(func() {
		select {
		case <-f.release:
		default:
			close(f.release)
		}
	})
	return g, p, f
}
func TestIndependentAIExactInputAndNoDurableOrToolEffects(t *testing.T) {
	g, p, f := independentAISetup(t)
	before, e := os.ReadFile(g.path)
	if e != nil {
		t.Fatal(e)
	}
	question := "private synthetic prompt marker"
	r, e := g.PreviewLocalAI(p, LocalAIDraft{Question: question, ServiceNames: []string{}})
	if e != nil {
		t.Fatal(e)
	}
	r.Question = "caller mutation"
	r.InputText = "caller injection"
	j, e := g.ExecuteLocalAI(p, r.ID, "independent-key-0001", true)
	if e != nil {
		t.Fatal(e)
	}
	select {
	case got := <-f.input:
		if got != question {
			t.Fatal("not exact reviewed input")
		}
	case <-time.After(time.Second):
		t.Fatal("not dispatched")
	}
	close(f.release)
	g.mu.Lock()
	done := g.localAI.jobs[j.JobID].done
	g.mu.Unlock()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("worker not completed")
	}
	result, e := g.LocalAIResult(p, j.JobID)
	if e != nil || result.Status != "succeeded" || result.Text == "" {
		t.Fatal("missing plain result", e)
	}
	after, e := os.ReadFile(g.path)
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("query/model instructions changed persistent state", e)
	}
	if len(g.state.Services) != 0 {
		t.Fatal("model output invoked tools")
	}
}
func TestIndependentAICancelJoinsOutsideGatewayLock(t *testing.T) {
	g, p, f := independentAISetup(t)
	r, e := g.PreviewLocalAI(p, LocalAIDraft{Question: "cancel owned fixture", ServiceNames: []string{}})
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.ExecuteLocalAI(p, r.ID, "independent-key-0002", true)
	if e != nil {
		t.Fatal(e)
	}
	select {
	case <-f.input:
	case <-time.After(time.Second):
		t.Fatal("not dispatched")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	result := make(chan LocalAIStatus, 1)
	errc := make(chan error, 1)
	go func() { s, e := g.CancelLocalAI(ctx, p, j.JobID); result <- s; errc <- e }()
	select {
	case <-f.canceled:
	case <-time.After(time.Second):
		t.Fatal("cancel not delivered")
	}
	locked := false
	until := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(until) {
		if g.mu.TryLock() {
			locked = true
			g.mu.Unlock()
			break
		}
		time.Sleep(time.Millisecond)
	}
	if !locked {
		t.Fatal("cancel waits under gateway lock")
	}
	s, e := g.LocalAIResult(p, j.JobID)
	if e != nil || s.Status != "cancel_requested" || s.Text != "" {
		t.Fatal("pending cancellation not truthful", s, e)
	}
	select {
	case <-result:
		t.Fatal("cancel reported joined before worker exit")
	default:
	}
	close(f.release)
	select {
	case s := <-result:
		if s.Status != "cancelled" {
			t.Fatal(s)
		}
	case <-time.After(time.Second):
		t.Fatal("cancel failed to join")
	}
	if e := <-errc; e != nil {
		t.Fatal(e)
	}
}
