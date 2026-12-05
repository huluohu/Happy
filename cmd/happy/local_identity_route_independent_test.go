package main

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIndependentInteractiveCannotFallThrough(t *testing.T) {
	for _, tail := range [][]string{
		{"-identity-action=initialize-interactive", "-identity-action="},
		{"position-before-mode", "-identity-action=initialize-interactive"},
		{"--", "-identity-action=initialize-interactive"},
	} {
		t.Run(strings.Join(tail, "_"), func(t *testing.T) {
			dir := t.TempDir()
			if e := os.Chmod(dir, 0700); e != nil {
				t.Fatal(e)
			}
			l, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			address := l.Addr().String()
			l.Close()
			args := []string{"-test.run=^TestRcloneCLIHelperProcess$", "--", "-data", dir, "-listen", address}
			args = append(args, tail...)
			ctx, cancel := context.WithTimeout(t.Context(), 1200*time.Millisecond)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], args...)
			cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			out, e := cmd.CombinedOutput()
			if ctx.Err() != nil || e == nil || !strings.Contains(string(out), "local_interactive_configuration_invalid") {
				t.Errorf("interactive request did not fail closed: timedout=%v err=%v output=%q", ctx.Err(), e, out)
			}
			if _, e = os.Stat(filepath.Join(dir, "access-token")); !os.IsNotExist(e) {
				t.Errorf("interactive request fell through into bootstrap side effect: %v", e)
			}
		})
	}
}
