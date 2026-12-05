package core

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

type cloudFixture struct {
	calls   atomic.Int32
	started chan string
	release chan struct{}
	stopped chan struct{}
}

func (f *cloudFixture) Ask(ctx context.Context, prompt string) (string, error) {
	f.calls.Add(1)
	f.started <- prompt
	defer func() { f.stopped <- struct{}{} }()
	select {
	case <-f.release:
		return "synthetic answer", nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}
func (*cloudFixture) Close() {}

func TestCloudReviewAndExactSingleSendRemainSeparateFromLocal(t *testing.T) {
	g, owner := credentialGateway(t)
	if _, e := g.IssueManagementSession(owner); e != nil {
		t.Fatal(e)
	}
	if _, e := g.PreviewCloudAI(owner, "disabled by default"); e == nil {
		t.Fatal("cloud enabled by default")
	}
	f := &cloudFixture{started: make(chan string, 1), release: make(chan struct{}), stopped: make(chan struct{}, 1)}
	g.initCloudAI(f)
	original := "  plain reviewed user question 中文\n "
	review, e := g.PreviewCloudAI(owner, original)
	if e != nil || review.Provider != "openai" || review.Prompt != original || f.calls.Load() != 0 {
		t.Fatal("failed closed review")
	}
	other, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "other-cloud-session")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(other); e != nil {
		t.Fatal(e)
	}
	if _, e := g.ConfirmCloudAI(context.Background(), other, review.ID, review.Provider, review.Consent); e == nil || f.calls.Load() != 0 {
		t.Fatal("same account in different session could consume approval")
	}
	if _, e := g.ExecuteLocalAI(owner, review.ID, "0123456789abcdef", true); e == nil {
		t.Fatal("local authority used cloud review")
	}
	if _, e := g.ConfirmCloudAI(context.Background(), owner, review.ID, "other", review.Consent); e == nil || f.calls.Load() != 0 {
		t.Fatal("wrong provider authorized")
	}
	if _, e := g.ConfirmCloudAI(context.Background(), owner, review.ID, review.Provider, ""); e == nil || f.calls.Load() != 0 {
		t.Fatal("missing disclosure acknowledgement")
	}
	j, e := g.ConfirmCloudAI(context.Background(), owner, review.ID, review.Provider, review.Consent)
	if e != nil || j.Status != "running" {
		t.Fatalf("reviewed send refused: %v", e)
	}
	select {
	case sent := <-f.started:
		if sent != original {
			t.Fatal("altered prompt")
		}
	case <-time.After(time.Second):
		t.Fatal("nothing sent")
	}
	if _, e := g.ConfirmCloudAI(context.Background(), owner, review.ID, review.Provider, review.Consent); e == nil || f.calls.Load() != 1 {
		t.Fatal("duplicate send accepted")
	}
	if _, e := g.CloudAIResult(other, review.ID); e == nil {
		t.Fatal("other session could query the first session's cloud result")
	}
	close(f.release)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		v, e := g.CloudAIResult(owner, review.ID)
		if e != nil {
			t.Fatal(e)
		}
		if v.Status == "succeeded" && v.Text == "synthetic answer" {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("missing same-session result")
}

func TestCloudSessionRevokeCancelsAndRefusesResult(t *testing.T) {
	g, owner := credentialGateway(t)
	if _, e := g.IssueManagementSession(owner); e != nil {
		t.Fatal(e)
	}
	f := &cloudFixture{started: make(chan string, 1), release: make(chan struct{}), stopped: make(chan struct{}, 1)}
	g.initCloudAI(f)
	rev, e := g.PreviewCloudAI(owner, "manual prompt")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ConfirmCloudAI(context.Background(), owner, rev.ID, rev.Provider, rev.Consent); e != nil {
		t.Fatal(e)
	}
	select {
	case <-f.started:
	case <-time.After(time.Second):
		t.Fatal("nothing sent")
	}
	g.RevokeAccountSession(owner)
	if _, err := g.CloudAIResult(owner, rev.ID); err == nil {
		t.Fatal("revoked result visible")
	}
	select {
	case <-f.stopped:
	case <-time.After(time.Second):
		t.Fatal("no cancellation")
	}
}
