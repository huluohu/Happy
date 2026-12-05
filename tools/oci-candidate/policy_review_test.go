package main

import (
	"archive/tar"
	"bytes"
	"flag"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"os"
	"path/filepath"
	"testing"
)

func reviewLayer(t *testing.T, link bool) string {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	h := &tar.Header{Name: "usr/local/bin/happy", Mode: 0755, Size: 4, Typeflag: tar.TypeReg}
	if link {
		h = &tar.Header{Name: "usr/local/bin/escape", Mode: 0777, Typeflag: tar.TypeSymlink, Linkname: "/host/private"}
	}
	if err := w.WriteHeader(h); err != nil {
		t.Fatal(err)
	}
	if !link {
		w.Write([]byte("test"))
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "layer.tar")
	if err := os.WriteFile(p, b.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}
func reviewRun(t *testing.T, base, layer string) error {
	t.Helper()
	oldF, oldA := flag.CommandLine, os.Args
	defer func() { flag.CommandLine, os.Args = oldF, oldA }()
	flag.CommandLine = flag.NewFlagSet("test-assembler", flag.ContinueOnError)
	os.Args = []string{"test-assembler", "-base", base, "-layer", layer, "-out", filepath.Join(t.TempDir(), "candidate.tar"), "-revision", "0123456789012345678901234567890123456789"}
	return run()
}
func TestIndependentWrongBaseCannotPassOnlyPlatformAdmission(t *testing.T) {
	cfg, _ := empty.Image.ConfigFile()
	cfg.OS = "linux"
	cfg.Architecture = "amd64"
	base, err := mutate.ConfigFile(empty.Image, cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "wrong-base.tar")
	tag, _ := name.NewTag("owned-wrong-base:test")
	if err = tarball.WriteToFile(path, tag, base); err != nil {
		t.Fatal(err)
	}
	if err = reviewRun(t, path, reviewLayer(t, false)); err == nil {
		t.Fatal("wrong unpinned base accepted solely by OS/architecture")
	}
}
func TestIndependentRuntimeSymlinkRejectedBeforeAssembly(t *testing.T) {
	base := os.Getenv("HAPPY_TEST_PINNED_BASE")
	if base == "" {
		t.Skip("explicit owned pinned base not supplied")
	}
	if err := reviewRun(t, base, reviewLayer(t, true)); err == nil {
		t.Fatal("unexpected runtime symlink accepted")
	}
}
