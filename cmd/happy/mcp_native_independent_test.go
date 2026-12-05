package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestMCPIndependentParseFailuresStayPrivate(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"invalid_mode", []string{"-mcp-stdio=PRIVATE_MARKER", "-mcp-credential-file=/private-file"}},
		{"invalid_conflicting_bool", []string{"-mcp-stdio", "-healthcheck=PRIVATE_MARKER", "-mcp-credential-file=/private-file"}},
		{"help_before_mode", []string{"-h", "-mcp-stdio", "-mcp-credential-file=/private-file"}},
		{"unknown_before_mode", []string{"-PRIVATE_MARKER", "-mcp-stdio", "-mcp-credential-file=/private-file"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			args := append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, tc.args...)
			cmd := exec.CommandContext(ctx, os.Args[0], args...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			var out, errout bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &errout
			err := cmd.Run()
			if ctx.Err() != nil {
				t.Fatal("child exceeded bound")
			}
			if out.Len() != 0 {
				t.Errorf("nonprotocol stdout: %q", out.String())
			}
			if err == nil || errout.String() != "mcp_stdio_conflict" {
				t.Errorf("expected fixed private admission failure; err=%v stderr=%q", err, errout.String())
			}
			entries, e := os.ReadDir(dir)
			if e != nil || len(entries) != 0 {
				t.Fatal("state touched", entries, e)
			}
		})
	}
}
