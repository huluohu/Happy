package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestRcloneCLIHelperProcess(t *testing.T) {
	if os.Getenv("HAPPY_TEST_RCLONE_CLI") != "1" {
		return
	}
	sep := 0
	for i, v := range os.Args {
		if v == "--" {
			sep = i + 1
			break
		}
	}
	os.Args = append([]string{"happy"}, os.Args[sep:]...)
	flag.CommandLine = flag.NewFlagSet("happy", flag.ExitOnError)
	if e := run(); e != nil {
		fmt.Fprint(os.Stderr, e.Error())
		os.Exit(17)
	}
	os.Exit(0)
}
func TestRcloneCLIModesRejectEvenEmptyInstallationFlags(t *testing.T) {
	for _, flagName := range []string{"rclone-binary", "rclone-sha256", "rclone-provenance"} {
		for _, mode := range []struct{ arg, want string }{{"--healthcheck", "healthcheck_conflict"}, {"--recovery-inspect=owned-candidate", "recovery_inspection_conflict"}, {"--identity-action=initialize", "rclone_startup_lifecycle_conflict"}} {
			t.Run(flagName+mode.arg, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRcloneCLIHelperProcess$", "--", mode.arg, "--"+flagName+"=")
				cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
				out, e := cmd.CombinedOutput()
				if e == nil || !strings.Contains(string(out), mode.want) {
					t.Fatalf("mode admission: %v %s", e, out)
				}
			})
		}
	}
}
