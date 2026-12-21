package native

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func forwardProgramFixture(t *testing.T, sourceLabel string) BinaryInventory {
	t.Helper()
	in := fixtureInventory(t, "amd64")
	root, out := t.TempDir(), t.TempDir()
	run := func(path string, args ...string) string {
		t.Helper()
		c := exec.Command(path, args...)
		c.Dir = root
		c.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "GOAMD64=v1", "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOPROXY=off")
		b, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("%s failed: %v: %s", filepath.Base(path), err, b)
		}
		return strings.TrimSpace(string(b))
	}
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module happy.local/happy\n\ngo 1.27\n"), 0600); err != nil {
		t.Fatal(err)
	}
	targets := []string{"cmd/happy", "packaging/native/linux-systemd/cmd/happy-native"}
	for i, role := range targets {
		dir := filepath.Join(root, filepath.FromSlash(role))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		// Distinct, never-executed dummy programs with real provenance.
		body := []byte("package main\nfunc main() { println(\"verified fixture role " + string(rune('A'+i)) + sourceLabel + "\") }\n")
		if err := os.WriteFile(filepath.Join(dir, "main.go"), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	run("git", "init", "--quiet")
	run("git", "add", ".")
	run("git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "synthetic provenance only")
	commit := run("git", "rev-parse", "HEAD")
	tree := run("git", "rev-parse", "HEAD^{tree}")
	for i, role := range targets {
		program := filepath.Join(out, filepath.Base(role))
		run(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-buildvcs=true", "-o", program, "./"+role)
		b, err := os.ReadFile(program)
		if err != nil {
			t.Fatal(err)
		}
		record := in.Product
		record.Path, record.SHA256, record.SourceCommit, record.SourceTree = program, digest(b), commit, tree
		if i == 0 {
			in.Product = record
		} else {
			in.Helper = record
		}
	}
	return in
}

func forwardBundleFixture(t *testing.T, old Manifest) (BinaryInventory, *VerifiedBundle) {
	t.Helper()
	in := forwardProgramFixture(t, "candidate")
	commit, tree := in.Product.SourceCommit, in.Product.SourceTree
	next := old
	next.SourceCommit, next.SourceTree = commit, tree
	next.ReleaseSequence, next.ReleaseID, next.Format = 2, "forward-v2-"+commit, "happy-native-linux-forward-v2"
	next.Files = append([]FileRecord{}, next.Files...)
	for i := range next.Files {
		switch next.Files[i].Path {
		case "happy":
			next.Files[i].SHA256 = in.Product.SHA256
		case "happy-native":
			next.Files[i].SHA256 = in.Helper.SHA256
		}
	}
	rawOld, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	blob, files, err := forwardEvidenceFixture(old, next, digest(rawOld), strings.Repeat("c", 40))
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		Cases []CompatibilityCase `json:"cases"`
	}
	if err := json.Unmarshal(blob, &cases); err != nil {
		t.Fatal(err)
	}
	addInventoryBytes(t, &in, evidencePath(binaryHash(old), binaryHash(next)), blob)
	for _, c := range cases.Cases {
		if _, ok := files[tracePath(c.TraceSHA256)]; !ok {
			t.Fatal("fixture trace missing")
		}
		addInventoryBytes(t, &in, tracePath(c.TraceSHA256), []byte("owned synthetic test trace "+c.Name))
	}
	in.Format = "happy-native-forward-inventory-v2"
	in.Predecessors = []Manifest{old}
	var built bytes.Buffer
	if _, err := BuildBundle(in, next.ReleaseID, next.ReleaseSequence, &built); err != nil {
		t.Fatalf("build exact forward inventory declined: %v", err)
	}
	b, err := verifyBytes(t, built.Bytes(), digest(built.Bytes()))
	if err != nil {
		t.Fatalf("verify real archive descriptor: %v", err)
	}
	if err := CheckUpgradeRelation(old, b); err != nil {
		t.Fatalf("exact sealed relation: %v", err)
	}
	return in, b
}

func TestBuildNativeForwardV2ArchiveWithRealDescriptorVerification(t *testing.T) {
	old, _ := restartProfileFixture()
	in, b := forwardBundleFixture(t, old.Manifest)
	next := b.Manifest
	next.UpgradeFrom = nil
	if CheckUpgradeRelation(next, b) == nil {
		t.Fatal("unbound manifest claimed exact no-op")
	}
	in.Predecessors = nil
	var built bytes.Buffer
	if _, err := BuildBundle(in, next.ReleaseID, next.ReleaseSequence, &built); err == nil || built.Len() != 0 {
		t.Fatal("built without predecessor")
	}
}
