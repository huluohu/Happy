package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestLocalInteractiveExplicitInputConflictBeforeTerminal(t *testing.T) {
	var output bytes.Buffer
	opened := false
	err := localIdentityWithTerminal(context.Background(), "missing", "initialize-interactive", "input.json", "policy.json", &output, func() (*os.File, error) { opened = true; return nil, os.ErrPermission })
	if err == nil || err.Error() != "local_interactive_input_conflict" || opened || output.Len() != 0 {
		t.Fatalf("explicit incompatible sources not rejected before terminal: %v opened=%v", err, opened)
	}
}

func TestLocalInteractiveExclusiveCLI(t *testing.T) {
	for _, extra := range [][]string{{"trailing"}, {"--identity-input="}, {"--listen=127.0.0.1:16666"}, {"--", "--identity-input=ignored"}} {
		args := append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--", "--identity-action=initialize-interactive"}, extra...)
		cmd := exec.Command(os.Args[0], args...)
		cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
		out, e := cmd.CombinedOutput()
		if e == nil || !strings.Contains(string(out), "local_interactive_configuration_invalid") {
			t.Fatalf("exclusive mode accepted incompatible args %v: %v %s", extra, e, out)
		}
	}
}
