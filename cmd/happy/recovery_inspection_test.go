package main

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/core"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func inspectionCommandFixture(t *testing.T) (string, string, []byte) {
	t.Helper()
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	backups := t.TempDir()
	os.Chmod(backups, 0700)
	raw := []byte(`{"schema":1,"services":[{"name":"synthetic-offline","listen":"127.0.0.1:22194","target":"127.0.0.1:23194","enabled":true}]}`)
	os.WriteFile(filepath.Join(dir, "state.json"), raw, 0600)
	candidate := filepath.Join(backups, "candidate.json")
	os.WriteFile(candidate, []byte(`{"schema":2}`), 0600)
	return dir, candidate, raw
}
func TestRecoveryInspectionCommandReportsWithoutTouchingPrivateStore(t *testing.T) {
	dir, candidate, before := inspectionCommandFixture(t)
	var output bytes.Buffer
	if e := runRecoveryInspection(dir, candidate, &output); e != nil {
		t.Fatal(e)
	}
	var report core.RecoveryInspection
	if json.Unmarshal(output.Bytes(), &report) != nil || report.Mode != "read-only" || report.GrantIssued || report.ApplyAvailable || report.Source.Schema != 1 {
		t.Fatal("wrong CLI result")
	}
	after, e := os.ReadFile(filepath.Join(dir, "state.json"))
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("CLI changed original", e)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatal("CLI created runtime files")
	}
}
func TestRecoveryInspectionActualBinaryRunsBeforeListenerOrCredentialStartup(t *testing.T) {
	dir, candidate, before := inspectionCommandFixture(t)
	binary := filepath.Join(t.TempDir(), "happy-inspection-test")
	build := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-o", binary, ".")
	if raw, e := build.CombinedOutput(); e != nil {
		t.Fatal("fixture build", e, string(raw))
	}
	run := exec.Command(binary, "-data", dir, "-recovery-inspect", candidate, "-listen", "deliberately-not-a-listener")
	raw, e := run.CombinedOutput()
	if e != nil {
		t.Fatal("offline branch not early", e, string(raw))
	}
	var report core.RecoveryInspection
	if json.Unmarshal(raw, &report) != nil || report.Source.Schema != 1 || report.Source.EnabledServices != 1 || report.ApplyAvailable {
		t.Fatal("binary did not return offline assessment")
	}
	after, e := os.ReadFile(filepath.Join(dir, "state.json"))
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("binary migrated state", e)
	}
	for _, suffix := range []string{".lock", ".v1.backup", ".identity-pending", ".identity-required"} {
		if _, e = os.Stat(filepath.Join(dir, "state.json"+suffix)); !os.IsNotExist(e) {
			t.Fatal("binary created mutation artifact", suffix)
		}
	}
	if _, e = os.Stat(filepath.Join(dir, "access-token")); !os.IsNotExist(e) {
		t.Fatal("binary created bootstrap credential")
	}
	for _, args := range [][]string{{"-identity-action", "initialize"}, {"-identity-input", "unread"}, {"-password-policy", "unread"}, {"-identity-action="}, {"-identity-input="}, {"-password-policy="}} {
		all := append([]string{"-data", dir, "-recovery-inspect", candidate}, args...)
		raw, e = exec.Command(binary, all...).CombinedOutput()
		if e == nil || !bytes.Contains(raw, []byte("recovery_inspection_conflict")) {
			t.Fatal("mixed inspection and lifecycle accepted", string(raw), e)
		}
	}
}

func TestRecoveryInspectionExplicitEmptyFlagNeverFallsThroughStartup(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "happy-empty-inspection-test")
	if raw, e := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-o", binary, ".").CombinedOutput(); e != nil {
		t.Fatal(e, string(raw))
	}
	occupied, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer occupied.Close()
	for _, flags := range [][]string{{"-recovery-inspect", ""}, {"-recovery-inspect="}, {"-recovery-inspect=", "-identity-action", "initialize"}, {"-recovery-inspect=", "-identity-input", "unread"}, {"-recovery-inspect=", "-password-policy", "unread"}, {"-recovery-inspect=", "-identity-action="}, {"-recovery-inspect=", "-identity-input="}, {"-recovery-inspect=", "-password-policy="}} {
		dir := filepath.Join(t.TempDir(), "must-not-be-created")
		args := append([]string{"-data", dir, "-listen", occupied.Addr().String()}, flags...)
		raw, e := exec.Command(binary, args...).CombinedOutput()
		if _, se := os.Stat(dir); !os.IsNotExist(se) {
			t.Fatal("empty inspection fell through and created data directory")
		}
		expected := "recovery_inspection_input_required"
		for _, f := range flags {
			if strings.HasPrefix(f, "-identity-") || strings.HasPrefix(f, "-password-policy") {
				expected = "recovery_inspection_conflict"
			}
		}
		if e == nil || !bytes.Contains(raw, []byte(expected)) {
			t.Fatal("empty inspection did not fail before startup", e, string(raw))
		}
	}
}
