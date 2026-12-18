package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestBaiduManagedStartupRefusesCallerCredentialAuthority(t *testing.T) {
	if _, err := os.Lstat("/opt/happy/activation.json"); !errors.Is(err, os.ErrNotExist) {
		t.Skip("requires an isolated host without a native installation")
	}
	// Neither supplied environment can be the root-owned manager transaction.
	for _, env := range []string{"CREDENTIALS_DIRECTORY=/tmp/not-a-protected-managed-root", "HAPPY_BAIDU_NETDISK_CLIENT_ID=owned-should-not-be-used"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestRcloneCLIHelperProcess$", "--", "baidu-managed-start")
		for _, old := range os.Environ() {
			if !strings.HasPrefix(old, "HAPPY_BAIDU_NETDISK_") && !strings.HasPrefix(old, "CREDENTIALS_DIRECTORY=") &&
				!strings.HasPrefix(old, "HAPPY_TEST_RCLONE_CLI=") {
				cmd.Env = append(cmd.Env, old)
			}
		}
		cmd.Env = append(cmd.Env, "HAPPY_TEST_RCLONE_CLI=1", env)
		raw, err := cmd.CombinedOutput()
		if err == nil || !bytes.Contains(raw, []byte("baidu_managed_start_refused")) || bytes.Contains(raw, []byte(env)) {
			t.Fatal("real selected process accepted caller-controlled credential authority")
		}
	}
}
