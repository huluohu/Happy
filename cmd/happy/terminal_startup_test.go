package main

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestTerminalCLIModesRejectEvenEmptyProfileFlag(t *testing.T) {
	for _, mode := range []struct{ arg, want string }{{"--healthcheck", "healthcheck_conflict"}, {"--recovery-inspect=owned", "recovery_inspection_conflict"}, {"--identity-action=initialize", "terminal_startup_lifecycle_conflict"}, {"", "terminal_requires_management_https"}} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		args := []string{"-test.run=^TestRcloneCLIHelperProcess$", "--", "--terminal-profiles="}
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
