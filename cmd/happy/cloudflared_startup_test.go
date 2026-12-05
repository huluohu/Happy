package main

import (
	"context"
	"encoding/base64"
	"happy.local/happy/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCloudflaredNativeStartupRequiresClosedExplicitInputs(t *testing.T) {
	close, e := configureCloudflaredStartup(context.Background(), nil, "", "", "")
	if e != nil {
		t.Fatal(e)
	}
	close()
	for _, v := range [][3]string{{"binary", "", ""}, {"", "credential", ""}, {"", "", "ca"}, {"binary", "credential", ""}} {
		close, e := configureCloudflaredStartup(context.Background(), nil, v[0], v[1], v[2])
		if e == nil {
			close()
			t.Fatal("partial startup accepted")
		}
	}
}
func TestCloudflaredCLIModesRejectEvenEmptyBinaryFlag(t *testing.T) {
	for _, mode := range []struct{ arg, want string }{{"--healthcheck", "healthcheck_conflict"}, {"--recovery-inspect=owned", "recovery_inspection_conflict"}, {"--identity-action=initialize", "cloudflared_startup_lifecycle_conflict"}, {"", "cloudflared_requires_management_https"}} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		args := []string{"-test.run=^TestRcloneCLIHelperProcess$", "--", "--cloudflared-binary="}
		if mode.arg != "" {
			args = append(args, mode.arg)
		}
		cmd := exec.CommandContext(ctx, os.Args[0], args...)
		cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
		out, e := cmd.CombinedOutput()
		cancel()
		if e == nil || !strings.Contains(string(out), mode.want) {
			t.Fatalf("%s: %v %s", mode.arg, e, out)
		}
	}
}

func TestCloudflaredNativePreparationAdmitsReviewedBinaryWithoutStartingProvider(t *testing.T) {
	source := os.Getenv("HAPPY_TEST_RESTRICTED_CLOUDFLARED_BINARY")
	if source == "" {
		t.Skip("explicit reviewed binary fixture unavailable")
	}
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	_, ca, _ := nativeManagementTLSFixture(t, dir)
	raw, e := os.ReadFile(source)
	if e != nil {
		t.Fatal(e)
	}
	binary := filepath.Join(dir, "connector")
	if e = os.WriteFile(binary, raw, 0500); e != nil {
		t.Fatal(e)
	}
	credential := filepath.Join(dir, "named.json")
	doc := `{"AccountTag":"` + strings.Repeat("a", 32) + `","TunnelSecret":"` + base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32))) + `","TunnelID":"4e222215-c633-4a5e-83e4-a193c639c44f"}`
	if e = os.WriteFile(credential, []byte(doc), 0600); e != nil {
		t.Fatal(e)
	}
	g, e := core.Open(filepath.Join(dir, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cleanup, e := configureCloudflaredStartup(ctx, g, binary, credential, ca)
	if e != nil {
		t.Fatal(e)
	}
	// Startup executes only the fixed --version admission. It does not call the
	// live execute API, and cannot mint an issued owner or approval by itself.
	g.Close()
	cleanup()
}
