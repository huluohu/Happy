package core

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"happy.local/happy/internal/cloudflaredmanager"
)

func cloudflaredPrivateFixture(t *testing.T) string {
	t.Helper()
	source := os.Getenv("HAPPY_TEST_CLOUDFLARED_BINARY")
	if source == "" {
		t.Skip("explicit official cloudflared artifact not provisioned; no component qualification")
	}
	in, e := os.Open(source)
	if e != nil {
		t.Fatal(e)
	}
	defer in.Close()
	path := filepath.Join(localPrivateDir(t), "cloudflared")
	out, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0500)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = io.Copy(out, in); e != nil {
		out.Close()
		t.Fatal(e)
	}
	if e = out.Close(); e != nil {
		t.Fatal(e)
	}
	return path
}
func TestCloudflaredComponentPrivateInstallationRealOffline(t *testing.T) {
	path := cloudflaredPrivateFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, e := OpenCloudflaredComponent(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close(context.Background()) })
	if c.Metadata().Version != cloudflaredmanager.OfficialVersion || c.Metadata().LiveQualified {
		t.Fatal("component qualification mislabeled")
	}
	d := cloudflaredmanager.Definition{TunnelID: cloudflaredSyntheticTunnel, Hostname: "fixture.example", Origin: "http://127.0.0.1:23001", OriginHost: "business.test:23001"}
	if e = c.ValidateIngress(ctx, d); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(path, 0600); e != nil {
		t.Fatal(e)
	}
	if e = c.ValidateIngress(ctx, d); e == nil {
		t.Fatal("lost executable custody accepted")
	}
	if e = c.Close(ctx); e != nil {
		t.Fatal(e)
	}
	if e = c.ValidateIngress(ctx, d); e == nil {
		t.Fatal("closed component reused")
	}
}
func TestCloudflaredComponentRejectsNativeBoundaryWithoutOpeningTunnel(t *testing.T) {
	path := cloudflaredPrivateFixture(t)
	alias := filepath.Join(filepath.Dir(path), "alias")
	if e := os.Symlink(path, alias); e != nil {
		t.Fatal(e)
	}
	for _, candidate := range []string{alias, path + "/../cloudflared", filepath.Base(path)} {
		if c, e := OpenCloudflaredComponent(context.Background(), candidate); e == nil {
			c.Close(context.Background())
			t.Fatalf("unsafe installation path accepted %q", candidate)
		}
	}
	if e := os.Chmod(path, 0555); e != nil {
		t.Fatal(e)
	}
	if c, e := OpenCloudflaredComponent(context.Background(), path); e == nil {
		c.Close(context.Background())
		t.Fatal("nonprivate executable mode accepted")
	}
	if e := os.Chmod(path, 0500); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(filepath.Dir(path), 0755); e != nil {
		t.Fatal(e)
	}
	if c, e := OpenCloudflaredComponent(context.Background(), path); e == nil {
		c.Close(context.Background())
		t.Fatal("nonprivate installation directory accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if c, e := OpenCloudflaredComponent(ctx, path); e == nil {
		c.Close(context.Background())
		t.Fatal("canceled installation admitted")
	}
}

func TestCloudflaredComponentRechecksDirectoryCustodyAfterOpen(t *testing.T) {
	path := cloudflaredPrivateFixture(t)
	c, e := OpenCloudflaredComponent(context.Background(), path)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close(context.Background())
	if e = os.Chmod(filepath.Dir(path), 0755); e != nil {
		t.Fatal(e)
	}
	d := cloudflaredmanager.Definition{TunnelID: cloudflaredSyntheticTunnel, Hostname: "fixture.example", Origin: "http://127.0.0.1:23001", OriginHost: "business.test:23001"}
	if e = c.ValidateIngress(context.Background(), d); e == nil {
		t.Fatal("directory custody loss ignored")
	}
}
