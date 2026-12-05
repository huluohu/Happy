package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Real run() subprocesses below contain only inputs guaranteed to fail before
// binding. Valid formal-profile startup would use the production wildcard bind
// and is deliberately NOT executed by these tests.
func formalEntryFailure(t *testing.T, args []string, want string) {
	t.Helper()
	cwd := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
	cmd.Dir = cwd
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	out, e := cmd.CombinedOutput()
	if ctx.Err() != nil || e == nil || string(out) != want {
		t.Fatalf("prebind refusal: timeout=%v err=%v output=%q want=%s", ctx.Err(), e, out, want)
	}
	entries, e := os.ReadDir(cwd)
	if e != nil || len(entries) != 0 {
		t.Fatal("refusal created default data", e)
	}
}
func TestFormalContainerMainMixedModesRefuseBeforeRead(t *testing.T) {
	input := "-formal-container-profile=/private/private-profile-marker"
	for _, args := range [][]string{{input, "-h"}, {input, input}, {input, "-unknown=private-marker"}, {input, "-local-ai-engine="}, {input, "-ddns-cloudflare-input="}, {input, "-mcp-stdio=false"}, {input, "-identity-action=initialize-interactive"}, {input, "-identity-input="}, {input, "-recovery-inspect="}, {input, "-healthcheck=false"}, {input, "-container-bind="}, {input, "-management-origin="}, {"-formal-container-profile="}} {
		formalEntryFailure(t, args, "formal_container_startup_conflict")
	}
}
func TestFormalContainerMainReservedAfterParserStop(t *testing.T) {
	for _, stop := range []string{"positional", "--"} {
		// Old main has no formal entry yet in RED. Invalid listen ensures its parser
		// fallback cannot accidentally bind or create bootstrap before this test fails.
		formalEntryFailure(t, []string{"-listen=invalid", stop, "-formal-container-profile=/private/private-profile-marker"}, "formal_container_startup_conflict")
	}
}
func TestFormalContainerMainPrivateReadAndParseBeforeBind(t *testing.T) {
	for _, kind := range []string{"missing", "mode", "symlink", "invalid-json"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			if e := os.Chmod(dir, 0700); e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(dir, "private-profile-marker.json")
			want := "formal_container_profile_unavailable"
			if kind != "missing" {
				if e := os.WriteFile(path, []byte(`{}`), 0600); e != nil {
					t.Fatal(e)
				}
			}
			switch kind {
			case "mode":
				if e := os.Chmod(path, 0644); e != nil {
					t.Fatal(e)
				}
			case "symlink":
				alias := filepath.Join(dir, "alias")
				if e := os.Symlink(path, alias); e != nil {
					t.Fatal(e)
				}
				path = alias
			case "invalid-json":
				want = "formal_container_profile_invalid"
			}
			formalEntryFailure(t, []string{"--formal-container-profile=" + path}, want)
			for _, name := range []string{"state.json", "state.json.lock", "access-token"} {
				if _, e := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(e) {
					t.Fatal("profile read started custody", name, e)
				}
			}
			if kind != "missing" {
				b, e := os.ReadFile(filepath.Join(dir, "private-profile-marker.json"))
				if e != nil || string(b) != "{}" {
					t.Fatal("input modified", e)
				}
			}
		})
	}
}
func TestFormalContainerMainLegacyProbeUnchanged(t *testing.T) {
	formalEntryFailure(t, []string{"-healthcheck", "-listen=invalid"}, "management_not_ready")
}
