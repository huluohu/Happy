package core

import (
	"context"
	"happy.local/happy/internal/cloudflaredmanager"
	"happy.local/happy/internal/dockermanager"
	"happy.local/happy/internal/passkey"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Only an owned sleep child is launched; the connector never receives Start.
func TestCloudflaredDeviceUnionDurableGrantAndSynchronousRevocation(t *testing.T) {
	g, owner, name := cloudflaredLiveFixture(t)
	if err := g.ConfigurePasskeys(passkey.Config{Origin: "https://happy.example.test", RPID: "happy.example.test"}); err != nil {
		t.Fatal(err)
	}
	if err := g.ConfigureDeviceAuthorization(); err != nil {
		t.Fatal(err)
	}
	ready, key, id := deviceReadyPending(t, g)
	grant, err := g.PreviewDeviceAuthorization(owner, ready.Code, g.now().UTC().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if job, err := g.ExecuteDeviceChange(owner, grant.ID, "k-"+strings.Repeat("1", 32)); err != nil || job.Status != "succeeded" {
		t.Fatal(job, err)
	}
	device := deviceSignIn(t, g, key, id, 2)
	var child *cloudflaredOwnedChild
	g.cloudflared.live.launch = func(ctx context.Context, _ cloudflaredmanager.Definition, _ cloudflaredmanager.Credential, _ []byte) (cloudflaredChild, error) {
		cmd := exec.CommandContext(ctx, "/bin/sleep", "30")
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		child = &cloudflaredOwnedChild{cmd: cmd, done: make(chan struct{})}
		go func() { _ = cmd.Wait(); close(child.done) }()
		return child, nil
	}
	review, err := g.PreviewCloudflaredLive(device, CloudflaredLiveDraft{Operation: cloudflaredStartOperation, Name: name, ConfigVersion: g.cloudflaredVersionLocked()})
	if err != nil {
		t.Fatal(err)
	}
	job, err := g.ExecuteCloudflaredLive(context.Background(), device, review.ID, "k-"+strings.Repeat("2", 32))
	if err != nil || job.Status != "succeeded" {
		t.Fatal(job, err)
	}
	engine := newDockerProtocolFixture(t)
	engine.config.OwnerID = owner.Actor
	manager, err := dockermanager.Open(engine.config, engine.tls)
	if err != nil {
		t.Fatal(err)
	}
	if err = g.ConfigureDocker(manager); err != nil {
		manager.Close(context.Background())
		t.Fatal(err)
	}
	dockerReview, err := g.PreviewDocker(t.Context(), device, DockerDraft{Operation: dockerStartOperation, Target: "owned-container", Version: 0})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = g.ExecuteDocker(t.Context(), device, dockerReview.ID, dockerReview.Digest, "mixed-device-start"); err != nil {
		t.Fatal(err)
	}
	dockerWaitReceipt(t, g, device, dockerReview, "succeeded")
	disk, err := load(g.path)
	if err != nil || disk.Schema != 33 || disk.DeviceAuthorizations == nil || disk.Cloudflared == nil || disk.Docker == nil {
		t.Fatal("mixed durable fields lost", err)
	}
	copy := clone(disk)
	if copy.Cloudflared == nil || copy.DeviceAuthorizations == nil || copy.Docker == nil {
		t.Fatal("clone dropped custody")
	}
	revoke, err := g.PreviewDeviceRevocation(owner, grant.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	if job, err := g.ExecuteDeviceChange(owner, revoke.ID, "k-"+strings.Repeat("3", 32)); err != nil || job.Status != "succeeded" {
		t.Fatal(job, err)
	}
	if child == nil || !child.Exited() {
		t.Fatal("device revoke returned before owned connector child exit")
	}
	if g.CheckPrincipal(owner) != nil {
		t.Fatal("unrelated primary session invalidated")
	}
	engine.mu.Lock()
	acceptedRunning, posts := engine.running, engine.posts
	engine.mu.Unlock()
	if !acceptedRunning || posts != 1 {
		t.Fatal("device revoke invented inverse Docker stop or replay")
	}
	stop, err := g.PreviewDocker(t.Context(), owner, DockerDraft{Operation: dockerStopOperation, Target: "owned-container", Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = g.ExecuteDocker(t.Context(), owner, stop.ID, stop.Digest, "mixed-primary-stop"); err != nil {
		t.Fatal(err)
	}
	dockerWaitReceipt(t, g, owner, stop, "succeeded")
	if g.CheckPrincipal(device) == nil {
		t.Fatal("revoked device session remains authorized")
	}
}
