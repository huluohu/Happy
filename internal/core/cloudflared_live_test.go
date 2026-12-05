package core

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"happy.local/happy/internal/cloudflaredmanager"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func cloudflaredTestCA(t *testing.T) []byte {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(4), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
func TestCloudflaredExplicitEdgeTrustPrivateSnapshot(t *testing.T) {
	raw := cloudflaredTestCA(t)
	path := filepath.Join(localPrivateDir(t), "edge-ca.pem")
	if e := os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	snapshot, e := LoadCloudflaredEdgeTrust(path)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(snapshot)
	if !bytes.Equal(raw, snapshot) {
		t.Fatal("trust changed")
	}
	if e := os.WriteFile(path, []byte("changed"), 0600); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(raw, snapshot) {
		t.Fatal("snapshot rebound")
	}
	if _, e := LoadCloudflaredEdgeTrust(path); e == nil {
		t.Fatal("bad CA accepted")
	}
	_ = context.Background()
}

func cloudflaredLiveFixture(t *testing.T) (*Gateway, Principal, string) {
	return cloudflaredLiveFixtureStages(t, nil)
}
func cloudflaredLiveFixtureStages(t *testing.T, observe func(*Gateway, Principal, string)) (*Gateway, Principal, string) {
	path := os.Getenv("HAPPY_TEST_RESTRICTED_CLOUDFLARED_BINARY")
	if path == "" {
		t.Skip("reviewed modified fixture not supplied")
	}
	t.Setenv("HAPPY_TEST_CLOUDFLARED_BINARY", path)
	c, e := OpenRestrictedCloudflaredComponent(context.Background(), cloudflaredPrivateFixture(t))
	if e != nil {
		t.Fatal(e)
	}
	g, p := fileInitializationGateway(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	credential := filepath.Join(localPrivateDir(t), "synthetic.json")
	if e := os.WriteFile(credential, cloudflaredSyntheticDocument(cloudflaredSyntheticTunnel), 0600); e != nil {
		t.Fatal(e)
	}
	credentials, e := LoadCloudflaredCredentials(credential)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { g.Close(); credentials.Close() })
	if e := g.ConfigureCloudflared(context.Background(), c, credentials); e != nil {
		t.Fatal(e)
	}
	if observe != nil {
		observe(g, p, "unconfigured")
	}
	if e := g.ConfigureCloudflaredEdgeTrust(cloudflaredTestCA(t)); e != nil {
		t.Fatal(e)
	}
	if observe != nil {
		observe(g, p, "configuredEmpty")
	}
	s := textSpecFixture()
	s.Name = "live-owned-http"
	s.Listen = freeAddress(t)
	s.Enabled = true
	_, port, _ := net.SplitHostPort(s.Listen)
	s.HTTPHost = "business.test:" + port
	applyShared(t, g, p, s, NewID())
	draft := CloudflaredDraft{Name: "owned-tunnel", Version: g.state.Version, SourceService: s.Name, TunnelID: cloudflaredSyntheticTunnel, Hostname: "fixture.example"}
	review, e := g.PreviewCloudflaredPreparation(context.Background(), p, draft)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := g.ExecuteCloudflaredPreparation(context.Background(), p, review.ID, "k-"+strings.Repeat("f", 32)); e != nil {
		t.Fatal(e)
	}
	return g, p, draft.Name
}
func TestCloudflaredLivePreviewIsSeparateBoundToTrustAndIssuedSession(t *testing.T) {
	g, p, name := cloudflaredLiveFixture(t)
	review, e := g.PreviewCloudflaredLive(p, CloudflaredLiveDraft{Operation: "cloudflared.start", Name: name, ConfigVersion: g.cloudflaredVersionLocked()})
	if e != nil {
		t.Fatal(e)
	}
	if review.Operation != "cloudflared.start" || review.TrustSHA256 == "" || review.ID == "" || review.Digest == "" {
		t.Fatal("incomplete live review", review)
	}
	called := false
	g.cloudflared.live.launch = func(context.Context, cloudflaredmanager.Definition, cloudflaredmanager.Credential, []byte) (cloudflaredChild, error) {
		called = true
		return nil, fail("owned_launch_guard")
	}
	if e := g.CancelCloudflaredLive(p, review.ID); e != nil {
		t.Fatal(e)
	}
	if _, e := g.ExecuteCloudflaredLive(context.Background(), p, review.ID, "k-"+strings.Repeat("e", 32)); e == nil {
		t.Fatal("cancelled live approval executed")
	}
	if called {
		t.Fatal("cancelled approval reached launcher")
	}
	if _, e := g.StartCloudflared(p, name); e == nil {
		t.Fatal("prepare promoted through old start shortcut")
	}
	other, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "unissued-live-owner")
	if e != nil {
		t.Fatal(e)
	}
	if _, e := g.PreviewCloudflaredLive(other, CloudflaredLiveDraft{Operation: "cloudflared.start", Name: name, ConfigVersion: g.cloudflaredVersionLocked()}); e == nil {
		t.Fatal("unissued session gained live approval")
	}
}
func TestCloudflaredSourceMutationSynchronouslyInvalidatesLiveApproval(t *testing.T) {
	g, p, name := cloudflaredLiveFixture(t)
	review, e := g.PreviewCloudflaredLive(p, CloudflaredLiveDraft{Operation: cloudflaredStartOperation, Name: name, ConfigVersion: g.cloudflaredVersionLocked()})
	if e != nil {
		t.Fatal(e)
	}
	s := copySpec(g.state.Services[0])
	s.Enabled = false
	applyShared(t, g, p, s, NewID())
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.cloudflared.live.plans[review.ID]; ok {
		t.Fatal("source changed but live approval still retained at publication")
	}
}

// This helper is an owned test subprocess, not a Cloudflare connector.
type cloudflaredOwnedChild struct {
	cmd  *exec.Cmd
	done chan struct{}
}

func (c *cloudflaredOwnedChild) Exited() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}
func (c *cloudflaredOwnedChild) Stop(context.Context) error {
	_ = c.cmd.Process.Kill()
	<-c.done
	return nil
}
func TestCloudflaredLiveExecuteSourceCloseJoinsOwnedChild(t *testing.T) {
	g, p, name := cloudflaredLiveFixture(t)
	var child *cloudflaredOwnedChild
	g.cloudflared.live.launch = func(ctx context.Context, _ cloudflaredmanager.Definition, _ cloudflaredmanager.Credential, _ []byte) (cloudflaredChild, error) {
		cmd := exec.CommandContext(ctx, "/bin/sleep", "30")
		if e := cmd.Start(); e != nil {
			return nil, e
		}
		child = &cloudflaredOwnedChild{cmd: cmd, done: make(chan struct{})}
		go func() { _ = cmd.Wait(); close(child.done) }()
		return child, nil
	}
	review, e := g.PreviewCloudflaredLive(p, CloudflaredLiveDraft{Operation: cloudflaredStartOperation, Name: name, ConfigVersion: g.cloudflaredVersionLocked()})
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.ExecuteCloudflaredLive(context.Background(), p, review.ID, "k-"+strings.Repeat("a", 32))
	if e != nil || j.Status != "succeeded" {
		t.Fatalf("%+v %v", j, e)
	}
	if child == nil {
		t.Fatal("no owned process")
	}
	state, e := g.CloudflaredStatus(p)
	if e != nil || len(state.Services) != 1 || state.Services[0].Runtime != "not_connected" {
		t.Fatalf("spawn misreported %+v %v", state, e)
	}
	s := copySpec(g.state.Services[0])
	s.Enabled = false
	applyShared(t, g, p, s, NewID())
	select {
	case <-child.done:
	default:
		t.Fatal("source publication returned before child joined")
	}
}

func TestCloudflaredOwnedChildStopRevokeAndFence(t *testing.T) {
	for _, mode := range []string{"stop", "revoke", "save-intent", "save-final", "expiry", "reprepare", "stop-generation"} {
		t.Run(mode, func(t *testing.T) {
			g, p, name := cloudflaredLiveFixture(t)
			var child *cloudflaredOwnedChild
			g.cloudflared.live.launch = func(ctx context.Context, _ cloudflaredmanager.Definition, _ cloudflaredmanager.Credential, _ []byte) (cloudflaredChild, error) {
				found := false
				for _, j := range g.state.Jobs {
					if j.Operation == cloudflaredStartOperation && j.Status == "unknown" {
						found = true
					}
				}
				if !found {
					t.Fatal("effect before durable intent")
				}
				cmd := exec.CommandContext(ctx, "/bin/sleep", "30")
				if e := cmd.Start(); e != nil {
					return nil, e
				}
				child = &cloudflaredOwnedChild{cmd, make(chan struct{})}
				go func() { _ = cmd.Wait(); close(child.done) }()
				return child, nil
			}
			if mode == "save-intent" {
				g.writer = &failingWriter{path: g.path, at: 1, after: true}
			}
			if mode == "save-final" {
				g.writer = &failingWriter{path: g.path, at: 2, after: true}
			}
			if mode == "expiry" {
				g.mu.Lock()
				p.authority.expires = time.Now().Add(500 * time.Millisecond)
				g.mu.Unlock()
			}
			r, e := g.PreviewCloudflaredLive(p, CloudflaredLiveDraft{Operation: cloudflaredStartOperation, Name: name, ConfigVersion: g.cloudflaredVersionLocked()})
			if e != nil {
				t.Fatal(e)
			}
			j, e := g.ExecuteCloudflaredLive(context.Background(), p, r.ID, "k-"+strings.Repeat("b", 32))
			if strings.HasPrefix(mode, "save-") {
				if e == nil || j.Status != "unknown" {
					t.Fatalf("uncertainty %+v %v", j, e)
				}
				if mode == "save-intent" && child != nil {
					t.Fatal("launched on uncertain intent")
				}
			} else {
				if e != nil {
					t.Fatal(e)
				}
			}
			switch mode {
			case "stop":
				r, e = g.PreviewCloudflaredLive(p, CloudflaredLiveDraft{Operation: cloudflaredStopOperation, Name: name, ConfigVersion: g.cloudflaredVersionLocked()})
				if e != nil {
					t.Fatal(e)
				}
				j, e = g.ExecuteCloudflaredLive(context.Background(), p, r.ID, "k-"+strings.Repeat("c", 32))
				if e != nil || j.Status != "succeeded" {
					t.Fatalf("stop %+v %v", j, e)
				}
			case "stop-generation":
				old, err := g.PreviewCloudflaredLive(p, CloudflaredLiveDraft{Operation: cloudflaredStopOperation, Name: name, ConfigVersion: g.cloudflaredVersionLocked()})
				if err != nil {
					t.Fatal(err)
				}
				fresh, err := g.PreviewCloudflaredLive(p, CloudflaredLiveDraft{Operation: cloudflaredStopOperation, Name: name, ConfigVersion: g.cloudflaredVersionLocked()})
				if err != nil {
					t.Fatal(err)
				}
				if _, err = g.ExecuteCloudflaredLive(context.Background(), p, fresh.ID, "k-"+strings.Repeat("e", 32)); err != nil {
					t.Fatal(err)
				}
				restart, err := g.PreviewCloudflaredLive(p, CloudflaredLiveDraft{Operation: cloudflaredStartOperation, Name: name, ConfigVersion: g.cloudflaredVersionLocked()})
				if err != nil {
					t.Fatal(err)
				}
				if _, err = g.ExecuteCloudflaredLive(context.Background(), p, restart.ID, "k-"+strings.Repeat("2", 32)); err != nil {
					t.Fatal(err)
				}
				if _, err = g.ExecuteCloudflaredLive(context.Background(), p, old.ID, "k-"+strings.Repeat("1", 32)); err == nil {
					t.Error("old stop approval consumed a newer run")
				}
				if child.Exited() {
					t.Error("old stop closed newer process")
				}
				g.RevokeAccountSession(p)
			case "revoke":
				g.RevokeAccountSession(p)
			case "expiry":
				time.Sleep(700 * time.Millisecond)
			case "reprepare":
				d := CloudflaredDraft{Name: name, Version: g.state.Version, SourceService: g.state.Services[0].Name, TunnelID: cloudflaredSyntheticTunnel, Hostname: "replaced.fixture.example"}
				prepare, err := g.PreviewCloudflaredPreparation(context.Background(), p, d)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = g.ExecuteCloudflaredPreparation(context.Background(), p, prepare.ID, "k-"+strings.Repeat("d", 32)); err != nil {
					t.Fatal(err)
				}
			}
			if child != nil {
				select {
				case <-child.done:
				default:
					t.Fatal("returned before owned child joined")
				}
			}
			g.mu.Lock()
			defer g.mu.Unlock()
			if len(g.cloudflared.live.runs) != 0 {
				t.Fatal("closed/expired run retained")
			}
		})
	}
}

func TestCloudflaredStatusProjectsControlAvailabilityNotProviderQualification(t *testing.T) {
	g, p, _ := cloudflaredLiveFixture(t)
	state, e := g.CloudflaredStatus(p)
	if e != nil {
		t.Fatal(e)
	}
	if !state.LiveAvailable || state.BlockedReason != "" || state.Component.LiveQualified {
		t.Fatalf("configured control incorrectly projected: %+v", state)
	}
	if len(state.Services) != 1 || state.Services[0].Runtime != "closed" {
		t.Fatal("configuration invented connection", state)
	}
	other, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "unissued-status")
	if e != nil {
		t.Fatal(e)
	}
	state, e = g.CloudflaredStatus(other)
	if e != nil {
		t.Fatal(e)
	}
	if state.LiveAvailable {
		t.Fatal("unissued authority projected live controls")
	}
	g.mu.Lock()
	saved := g.cloudflared.live.trust
	g.cloudflared.live.trust = []byte("invalid owned CA")
	g.mu.Unlock()
	state, e = g.CloudflaredStatus(p)
	if e != nil {
		t.Fatal(e)
	}
	if state.LiveAvailable {
		t.Fatal("invalid CA projected live controls")
	}
	g.mu.Lock()
	g.cloudflared.live.trust = saved
	g.mu.Unlock()
}
