package server

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func alipanCopyJournal(t *testing.T, source string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "retained")
	if out, e := exec.Command("cp", "-a", "--", source, dst).CombinedOutput(); e != nil {
		t.Fatalf("copy fixture journal: %v %s", e, out)
	}
	return dst
}

func stageOwnedColdCopy(t *testing.T, sourceState string) string {
	t.Helper()
	base := t.TempDir()
	if e := os.Chmod(base, 0700); e != nil {
		t.Fatal(e)
	}
	archive := filepath.Join(base, "happy-volume.owned")
	if out, e := exec.Command("tar", "--format=gnu", "-czf", archive, "-C", filepath.Dir(sourceState), ".").CombinedOutput(); e != nil {
		t.Fatalf("archive stopped synthetic gateway: %v %s", e, out)
	}
	if e := os.Chmod(archive, 0600); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(archive)
	if e != nil {
		t.Fatal(e)
	}
	out, e := exec.Command("python3", "../../docker/stage-cold-restore.py", archive, "--sha256", fmt.Sprintf("%x", sha256.Sum256(raw)), "--private-parent", base).CombinedOutput()
	line := strings.TrimSpace(string(out))
	if e != nil || !strings.HasPrefix(line, "restore_stage_ready ") {
		t.Fatalf("cold stage: %v %s", e, out)
	}
	dest := strings.TrimPrefix(line, "restore_stage_ready ")
	if filepath.Dir(dest) != base || dest == filepath.Dir(sourceState) {
		t.Fatal("non-independent local cold stage")
	}
	return filepath.Join(dest, "state.json")
}
