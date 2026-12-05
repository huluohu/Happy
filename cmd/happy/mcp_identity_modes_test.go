package main

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestMCPInteractiveIdentityModesCannotCombine(t *testing.T) {
	for _, args := range [][]string{
		{"-mcp-stdio", "-mcp-credential-file=/private-mode-marker", "-identity-action=initialize-interactive"},
		{"-identity-action=initialize-interactive", "-mcp-stdio", "-mcp-credential-fd=3"},
		{"-identity-action", "initialize-interactive", "--", "-mcp-stdio", "-mcp-credential-file=/private-mode-marker"},
	} {
		t.Run(args[0]+args[len(args)-1], func(t *testing.T) {
			dir := t.TempDir()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			argv := append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)
			cmd := exec.CommandContext(ctx, os.Args[0], argv...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			out, err := cmd.CombinedOutput()
			if ctx.Err() != nil || err == nil || string(out) != "mcp_stdio_conflict" {
				t.Fatalf("mixed mode did not fail privately: %v %q", err, out)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 0 {
				t.Fatal("mixed mode touched state")
			}
		})
	}
}
