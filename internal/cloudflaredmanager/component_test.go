package cloudflaredmanager

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func officialInstallation(t *testing.T) Installation {
	t.Helper()
	officialBinary := os.Getenv("HAPPY_TEST_CLOUDFLARED_BINARY")
	if officialBinary == "" {
		t.Skip("explicit qualified official component fixture not provisioned")
	}
	st, e := os.Lstat(officialBinary)
	if e != nil {
		t.Fatal("explicit official component fixture unavailable", e)
	}
	return Installation{BinaryPath: officialBinary, Custody: func(f *os.File) bool {
		got, e := f.Stat()
		return e == nil && os.SameFile(st, got) && got.Mode().Perm() == 0500
	}}
}
func TestOfficialComponentRealVersionAndOfflineIngress(t *testing.T) {
	in := officialInstallation(t)
	c, e := Open(context.Background(), in)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close(context.Background())
	m := c.Metadata()
	if m.Version != "2026.11.0" || m.SHA256 != "51f7c68b57ed7269164075d7e789efce5b59355982f06392deeb037d982a51fd" || m.LiveQualified {
		t.Fatal(m)
	}
	d := Definition{TunnelID: "4e222215-c633-4a5e-83e4-a193c639c44f", Hostname: "fixture.example", Origin: "http://127.0.0.1:23001", OriginHost: "business.test:23001"}
	if e = c.ValidateIngress(context.Background(), d); e != nil {
		t.Fatal("actual official ingress validate", e)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if e = c.ValidateIngress(canceled, d); e == nil {
		t.Fatal("canceled validation started")
	}
	if e = c.Close(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e = c.ValidateIngress(context.Background(), d); e == nil {
		t.Fatal("closed component usable")
	}
}
func TestOfficialComponentAdmissionFailsClosed(t *testing.T) {
	in := officialInstallation(t)
	if _, e := Open(context.Background(), Installation{BinaryPath: in.BinaryPath}); e == nil {
		t.Fatal("missing custody admitted")
	}
	dir := t.TempDir()
	for _, mode := range []os.FileMode{0600, 0777} {
		p := filepath.Join(dir, "wrong-"+mode.String())
		if e := os.WriteFile(p, []byte("not an official connector"), mode); e != nil {
			t.Fatal(e)
		}
		_, e := Open(context.Background(), Installation{BinaryPath: p, Custody: func(*os.File) bool { return true }})
		if e == nil {
			t.Fatal("untrusted content admitted")
		}
	}
	symlink := filepath.Join(dir, "symlink")
	if e := os.Symlink(in.BinaryPath, symlink); e != nil {
		t.Fatal(e)
	}
	in.BinaryPath = symlink
	if _, e := Open(context.Background(), in); e == nil {
		t.Fatal("symlink admitted")
	}
	for _, p := range []string{"cloudflared", "/tmp/../bin/cloudflared", "/does-not-exist"} {
		in.BinaryPath = p
		if _, e := Open(context.Background(), in); e == nil {
			t.Fatal("bad path admitted", p)
		}
	}
}
func TestDefinitionRejectsScopeAndConfigInjection(t *testing.T) {
	d := Definition{TunnelID: "4e222215-c633-4a5e-83e4-a193c639c44f", Hostname: "fixture.example", Origin: "http://127.0.0.1:23001", OriginHost: "business.test:23001"}
	raw, e := renderDefinition(d)
	if e != nil || !strings.Contains(string(raw), "http_status:404") {
		t.Fatal(string(raw), e)
	}
	for _, v := range []Definition{{TunnelID: "--token=secret", Hostname: d.Hostname, Origin: d.Origin, OriginHost: d.OriginHost}, {TunnelID: d.TunnelID, Hostname: "*.example", Origin: d.Origin, OriginHost: d.OriginHost}, {TunnelID: d.TunnelID, Hostname: "x\ningress: []", Origin: d.Origin, OriginHost: d.OriginHost}, {TunnelID: d.TunnelID, Hostname: d.Hostname, Origin: "http://169.254.169.254:80", OriginHost: d.OriginHost}, {TunnelID: d.TunnelID, Hostname: d.Hostname, Origin: "http://127.0.0.1:23001/path?secret=x", OriginHost: d.OriginHost}, {TunnelID: d.TunnelID, Hostname: d.Hostname, Origin: d.Origin, OriginHost: "business.test:23002"}} {
		if _, e = renderDefinition(v); e == nil {
			t.Fatal("invalid definition admitted", v)
		}
	}
	second, e := renderDefinition(d)
	if e != nil || !bytes.Equal(raw, second) {
		t.Fatal("same approved definition did not render deterministic exact bytes", e)
	}
}

func TestOfficialComponentPinnedDescriptorSurvivesPathReplacement(t *testing.T) {
	provision := officialInstallation(t)
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "cloudflared")
	src, e := os.Open(provision.BinaryPath)
	if e != nil {
		t.Fatal(e)
	}
	defer src.Close()
	dst, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0500)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = io.Copy(dst, src); e != nil {
		t.Fatal(e)
	}
	if e = dst.Close(); e != nil {
		t.Fatal(e)
	}
	expected, e := os.Stat(path)
	if e != nil {
		t.Fatal(e)
	}
	c, e := Open(context.Background(), Installation{BinaryPath: path, Custody: func(f *os.File) bool { actual, e := f.Stat(); return e == nil && os.SameFile(expected, actual) }})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close(context.Background())
	if e = os.Rename(path, path+".retained"); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, []byte("not an official executable"), 0700); e != nil {
		t.Fatal(e)
	}
	d := Definition{TunnelID: "4e222215-c633-4a5e-83e4-a193c639c44f", Hostname: "fixture.example", Origin: "http://127.0.0.1:23001", OriginHost: "business.test:23001"}
	if e = c.ValidateIngress(context.Background(), d); e != nil {
		t.Fatal("path replacement replaced admitted descriptor", e)
	}
	if _, e = Open(context.Background(), Installation{BinaryPath: path, Custody: func(*os.File) bool { return true }}); e == nil {
		t.Fatal("replacement was newly admitted")
	}
}
func TestOfficialComponentCloseCancelsAndJoinsInFlightValidation(t *testing.T) {
	in := officialInstallation(t)
	original := in.Custody
	var pause atomic.Bool
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	in.Custody = func(f *os.File) bool {
		if pause.Load() {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-release
		}
		return original(f)
	}
	c, e := Open(context.Background(), in)
	if e != nil {
		t.Fatal(e)
	}
	pause.Store(true)
	result := make(chan error, 1)
	go func() {
		result <- c.ValidateIngress(context.Background(), Definition{TunnelID: "4e222215-c633-4a5e-83e4-a193c639c44f", Hostname: "fixture.example", Origin: "http://127.0.0.1:23001", OriginHost: "business.test:23001"})
	}()
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if e = c.Close(ctx); e == nil {
		t.Fatal("close claimed joined while admitted native validation still held")
	}
	close(release)
	if e = <-result; e == nil {
		t.Fatal("canceled in-flight validation succeeded")
	}
	if e = c.Close(context.Background()); e != nil {
		t.Fatal(e)
	}
}

func TestNativeExecutableModeRejectsPrivilegeBitsWithoutExecutingThem(t *testing.T) {
	for _, mode := range []os.FileMode{0500, 0555, 0755} {
		if !safeExecutableMode(mode) {
			t.Fatalf("ordinary executable mode rejected: %s", mode)
		}
	}
	for _, mode := range []os.FileMode{0500 | os.ModeSetuid, 0500 | os.ModeSetgid, 0500 | os.ModeSetuid | os.ModeSetgid, 0777, 0600, os.ModeSymlink | 0500, os.ModeDir | 0500} {
		if safeExecutableMode(mode) {
			t.Errorf("unsafe executable mode admitted: %s", mode)
		}
	}
}

func TestDefinitionRejectsNilTunnelIdentity(t *testing.T) {
	if _, e := renderDefinition(Definition{TunnelID: "00000000-0000-0000-0000-000000000000", Hostname: "fixture.example", Origin: "http://127.0.0.1:23001", OriginHost: "business.test:23001"}); e == nil {
		t.Fatal("nil tunnel identity admitted")
	}
}
