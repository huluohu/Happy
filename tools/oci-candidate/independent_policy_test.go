package main

import (
	"archive/tar"
	"flag"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// Explicit local fixtures only. The default suite does not fetch or rebuild images.
func fixtureEnv(t *testing.T, key string) string {
	t.Helper()
	v := os.Getenv(key)
	if v == "" {
		t.Skip("explicit local fixture not supplied: " + key)
	}
	return v
}
func fixtureRevision(t *testing.T) string { return fixtureEnv(t, "HAPPY_TEST_OCI_REVISION") }
func fixtureLayer(t *testing.T) string    { return fixtureEnv(t, "HAPPY_TEST_OCI_LAYER") }
func fixtureManifest(t *testing.T) string { return fixtureEnv(t, "HAPPY_TEST_OCI_MANIFEST") }
func fixtureBase(t *testing.T) string     { return fixtureEnv(t, "HAPPY_TEST_PINNED_BASE") }

func TestIndependentRealOldCandidatePositive(t *testing.T) {
	img, e := tarball.ImageFromPath(fixtureBase(t), nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = validatePinnedBase(img); e != nil {
		t.Fatal(e)
	}
	if e = validateRuntimeLayer(fixtureLayer(t), fixtureManifest(t), fixtureRevision(t)); e != nil {
		t.Fatal(e)
	}
}
func TestIndependentMemberPolicyExactReasons(t *testing.T) {
	base := fixtureBase(t)
	e := reviewRun(t, base, reviewLayer(t, true))
	if e == nil || e.Error() != "runtime entry path or metadata forbidden" {
		t.Fatalf("unexpected reason (missing manifest must not mask guard): %v", e)
	}
}

func TestIndependentActualEntryDiagnostic(t *testing.T) {
	f, e := os.Open(fixtureLayer(t))
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	tr := tar.NewReader(f)
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
		if e = runtimeEntryPolicy(h); e != nil {
			t.Fatalf("name=%q type=%d mode=%o link=%q pax=%v format=%v: %v", h.Name, h.Typeflag, h.Mode, h.Linkname, h.PAXRecords, h.Format, e)
		}
	}
}

func TestIndependentActualReassemblyPreservesOldCandidateDigest(t *testing.T) {
	if os.Getenv("HAPPY_TEST_OCI_REASSEMBLE") != "1" {
		t.Skip("large archive reassembly requires HAPPY_TEST_OCI_REASSEMBLE=1; do not combine with race")
	}
	if filepath.Clean(fixtureManifest(t)) != filepath.Join(filepath.Dir(fixtureLayer(t)), "runtime-file-manifest.json") {
		t.Fatal("run requires runtime-file-manifest.json beside layer")
	}

	oldF, oldA := flag.CommandLine, os.Args
	defer func() { flag.CommandLine, os.Args = oldF, oldA }()
	flag.CommandLine = flag.NewFlagSet("independent-actual", flag.ContinueOnError)
	out := filepath.Join(t.TempDir(), "candidate.tar")
	os.Args = []string{"independent-actual", "-base", fixtureBase(t), "-layer", fixtureLayer(t), "-out", out, "-revision", fixtureRevision(t)}
	if e := run(); e != nil {
		t.Fatal(e)
	}
	old, e := tarball.ImageFromPath(fixtureEnv(t, "HAPPY_TEST_OCI_REFERENCE_ARCHIVE"), nil)
	if e != nil {
		t.Fatal(e)
	}
	fresh, e := tarball.ImageFromPath(out, nil)
	if e != nil {
		t.Fatal(e)
	}
	a, e := old.Digest()
	if e != nil {
		t.Fatal(e)
	}
	b, e := fresh.Digest()
	if e != nil || a != b {
		t.Fatal("actual reassembly drift", a, b, e)
	}
}
