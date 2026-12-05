package core

import (
	"context"
	"testing"
	"time"
)

func TestLocalAIAdmittedJobOutlivesRequestContext(t *testing.T) {
	g, p, f := independentAISetup(t)
	plan, e := g.PreviewLocalAI(p, LocalAIDraft{Question: "owned detached query", ServiceNames: []string{}})
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	job, e := g.ExecuteLocalAIContext(ctx, p, plan.ID, "detached-admission-key", true)
	if e != nil {
		t.Fatal(e)
	}
	select {
	case <-f.input:
	case <-time.After(time.Second):
		t.Fatal("not started")
	}
	cancel()
	select {
	case <-f.canceled:
		t.Fatal("request disconnect canceled admitted job")
	case <-time.After(30 * time.Millisecond):
	}
	close(f.release)
	g.mu.Lock()
	done := g.localAI.jobs[job.JobID].done
	g.mu.Unlock()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("job did not join")
	}
	result, e := g.LocalAIResult(p, job.JobID)
	if e != nil || result.Status != "succeeded" || result.Text == "" {
		t.Fatal("lost detached result", e)
	}
	again, e := g.ExecuteLocalAIContext(context.Background(), p, plan.ID, "detached-admission-key", true)
	if e != nil || again.JobID != job.JobID {
		t.Fatal("original tuple did not recover", e)
	}
}

func TestLocalAINilAdmissionContextDoesNotConsume(t *testing.T) {
	g, p, _ := localAIFixture(t)
	plan, e := g.PreviewLocalAI(p, LocalAIDraft{Question: "owned nil context", ServiceNames: []string{}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteLocalAIContext(nil, p, plan.ID, "nil-admission-key", true); e == nil || e.Error() != "invalid_input" {
		t.Fatal("nil admitted", e)
	}
	cap, e := g.LocalAICapability(p)
	if e != nil || cap.Budget.Remaining != 6 {
		t.Fatal("nil consumed budget", e)
	}
	if e = g.CancelLocalAIReview(p, plan.ID); e != nil {
		t.Fatal("nil consumed review", e)
	}
}
