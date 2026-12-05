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

func TestACMENativeCLIAdmissionBeforePrivateInput(t *testing.T) {
	flags := []string{"listen=127.0.0.1:16666", "container-bind=", "container-management-network=", "management-origin=", "management-tls-input=", "management-ca=", "healthcheck=false", "data=unused", "device-authorization=false", "passkey-origin=", "passkey-rp-id=", "rclone-binary=", "rclone-sha256=", "rclone-provenance=", "oidc-secrets=", "password-policy=", "identity-action=", "identity-input=", "recovery-inspect=", "docker-input=", "terminal-profiles=", "cloudflared-binary=", "cloudflared-credentials=", "cloudflared-edge-ca="}
	for _, extra := range flags {
		t.Run(extra, func(t *testing.T) {
			dir := t.TempDir()
			input := filepath.Join(dir, "must-not-read")
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRcloneCLIHelperProcess$", "--", "--acme-prepare-input="+input, "--"+extra)
			cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			cmd.Dir = dir
			out, e := cmd.CombinedOutput()
			if e == nil || !strings.Contains(string(out), "acme_prepare_conflict") {
				t.Fatal(e, string(out))
			}
			entries, e := os.ReadDir(dir)
			if e != nil || len(entries) != 0 {
				t.Fatal("conflict touched state", entries, e)
			}
		})
	}
}
func TestACMENativeCLIEmptyDuplicatePositionalAndNoTTY(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{{[]string{"--acme-prepare-input="}, "acme_prepare_input_required"}, {[]string{"--acme-prepare-input=/missing", "--acme-prepare-input=/other"}, "acme_prepare_conflict"}, {[]string{"--acme-prepare-input=/missing", "extra"}, "acme_prepare_conflict"}, {[]string{"--acme-prepare-input=/missing"}, "local_terminal_required"}} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		args := append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, tc.args...)
		cmd := exec.CommandContext(ctx, os.Args[0], args...)
		cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
		out, e := cmd.CombinedOutput()
		cancel()
		if e == nil || !strings.Contains(string(out), tc.want) {
			t.Fatal(tc, e, string(out))
		}
	}
}
func TestACMENativeCLIReservedTokenAndTrailingModes(t *testing.T) {
	for _, arg := range []string{"-acme-prepare-input", "--acme-prepare-input", "-acme-prepare-input=x", "--acme-prepare-input=x"} {
		if !acmePrepareRequested([]string{"extra", arg}) {
			t.Fatal("missed reserved token", arg)
		}
	}
	for _, arg := range []string{"/tmp/--acme-prepare-input=x", "--data=/tmp/--acme-prepare-input=x", "prefix-acme-prepare-input", "--acme-prepare-input-extra=x"} {
		if acmePrepareRequested([]string{arg}) {
			t.Fatal("substring false positive", arg)
		}
	}
	for _, tail := range [][]string{{"extra", "-acme-prepare-input", "/missing"}, {"--", "--acme-prepare-input=/missing"}, {"extra", "--acme-prepare-input="}} {
		dir := t.TempDir()
		args := []string{"-test.run=^TestRcloneCLIHelperProcess$", "--", "--data=" + filepath.Join(dir, "never-created")}
		args = append(args, tail...)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		cmd := exec.CommandContext(ctx, os.Args[0], args...)
		cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
		out, e := cmd.CombinedOutput()
		cancel()
		if e == nil || !strings.Contains(string(out), "acme_prepare_conflict") {
			t.Fatal(tail, e, string(out))
		}
		entries, e := os.ReadDir(dir)
		if e != nil || len(entries) != 0 {
			t.Fatal("trailing request wrote", entries, e)
		}
	}
}
