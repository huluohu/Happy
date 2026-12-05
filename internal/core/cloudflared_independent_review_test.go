package core

import (
	"context"
	"os/exec"
	"strings"
	"testing"

	"happy.local/happy/internal/cloudflaredmanager"
)

// This guard replaces the native provider launcher before any live execution.
// Only an owned /bin/sleep child is ever started by this review probe.
func reviewCloudflaredOwnedLauncher(t *testing.T, g *Gateway) {
	t.Helper()
	g.cloudflared.live.launch = func(ctx context.Context, _ cloudflaredmanager.Definition, _ cloudflaredmanager.Credential, _ []byte) (cloudflaredChild, error) {
		cmd := exec.CommandContext(ctx, "/bin/sleep", "30")
		if e := cmd.Start(); e != nil {
			return nil, e
		}
		child := &cloudflaredOwnedChild{cmd: cmd, done: make(chan struct{})}
		go func() { _ = cmd.Wait(); close(child.done) }()
		return child, nil
	}
}
func TestCloudflaredIndependentPreparationReceiptCannotSubstituteLiveReceipt(t *testing.T) {
	g, p, name := cloudflaredLiveFixture(t)
	reviewCloudflaredOwnedLauncher(t, g)
	review, e := g.PreviewCloudflaredLive(p, CloudflaredLiveDraft{Operation: cloudflaredStartOperation, Name: name, ConfigVersion: g.cloudflaredVersionLocked()})
	if e != nil {
		t.Fatal(e)
	}
	job, e := g.ExecuteCloudflaredLive(context.Background(), p, review.ID, "k-"+strings.Repeat("9", 32))
	if e != nil || job.Status != "succeeded" {
		t.Fatal(job, e)
	}
	if receipt, e := g.CloudflaredLiveReceipt(p, review.ID); e != nil || receipt.ID != job.ID {
		t.Fatal("dedicated original live receipt missing", e)
	}
	if receipt, e := g.CloudflaredReceipt(p, review.ID); e == nil {
		t.Fatal("preparation receipt namespace accepted live operation", receipt.Operation)
	}
}
