//go:build linux

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func acmePreflightCommand(t *testing.T, args ...string) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	args = append([]string{"acme-renewal-preflight"}, args...)
	if binary := os.Getenv("HAPPY_ACME_PREFLIGHT_BINARY"); binary != "" {
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Dir = t.TempDir()
		return cmd.CombinedOutput()
	}
	cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	return cmd.CombinedOutput()
}

func TestNativeACMEPreflightRejectsMissingPolicyWithoutStarting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "no-policy.json")
	got, err := acmePreflightCommand(t, "--policy", path)
	if err == nil || !strings.HasSuffix(strings.TrimSpace(string(got)), "acme_renewal_preflight_unavailable") || strings.Count(strings.TrimSpace(string(got)), "\n") != 0 {
		if len(got) > 300 {
			got = got[:300]
		}
		t.Fatalf("expected only the private preflight refusal, got %q / %v", got, err)
	}
}

func TestNativeACMEPreflightAcceptsLiveOptInAndKeepsArgumentsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.json")
	for _, args := range [][]string{{"--check-live", "--policy", path}, {"--policy=" + path, "--check-live"}} {
		got, err := acmePreflightCommand(t, args...)
		if err == nil || !strings.Contains(string(got), "acme_renewal_preflight_unavailable") {
			t.Fatalf("live request did not reach policy gate: %s / %v", got, err)
		}
	}
	for _, args := range [][]string{{"--check-live"}, {"--policy=" + path, "--check-live", "--check-live"}, {"--policy", path, "--origin=https://other.test:19443"}, {"--policy", path, "--policy=" + path}} {
		got, err := acmePreflightCommand(t, args...)
		if err == nil || !strings.Contains(string(got), "acme_renewal_preflight_usage") {
			t.Fatalf("unexpected flag admitted: %s / %v", got, err)
		}
	}
}
