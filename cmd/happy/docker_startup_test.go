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

func TestDockerCLIModesRejectEvenEmptyPrivateInputFlag(t *testing.T) {
	for _, mode := range []struct {
		args []string
		want string
	}{{[]string{"--healthcheck"}, "healthcheck_conflict"}, {[]string{"--recovery-inspect=owned"}, "recovery_inspection_conflict"}, {[]string{"--identity-action=initialize"}, "docker_startup_lifecycle_conflict"}, {[]string{"--identity-input="}, "docker_startup_lifecycle_conflict"}, {[]string{"--container-bind="}, "docker_container_management_required"}, {[]string{"--container-management-network="}, "docker_container_management_required"}, {nil, "docker_requires_management_https"}} {
		t.Run(mode.want+strings.Join(mode.args, ""), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			dir := filepath.Join(t.TempDir(), "not-created")
			args := []string{"-test.run=^TestRcloneCLIHelperProcess$", "--", "--data=" + dir, "--docker-input="}
			args = append(args, mode.args...)
			cmd := exec.CommandContext(ctx, os.Args[0], args...)
			cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			out, e := cmd.CombinedOutput()
			if e == nil || !strings.Contains(string(out), mode.want) {
				t.Fatalf("wanted %s: %v %s", mode.want, e, out)
			}
			if _, e = os.Lstat(dir); !os.IsNotExist(e) {
				t.Fatal("mode conflict created data/state", e)
			}
		})
	}
}
