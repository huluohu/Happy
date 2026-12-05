package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNativeSMBConfigPreviewIsSignedReadOnlyAndScoped(t *testing.T) {
	base := t.TempDir()
	share, state := filepath.Join(base, "share"), filepath.Join(base, "state")
	for _, dir := range []string{share, state} {
		if e := os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	for _, name := range []string{"cache", "private", "state", "lock", "pid", "ipc"} {
		if e := os.Mkdir(filepath.Join(state, name), 0700); e != nil {
			t.Fatal(e)
		}
	}
	args := []string{"smb-config-preview", "--share-dir=" + share, "--state-dir=" + state, "--username=fixture-user", "--port=14445"}
	run := func(a []string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, a...)...)
		cmd.Dir = base
		cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
		return cmd.CombinedOutput()
	}
	out, e := run(args)
	if e != nil {
		t.Fatalf("Samba config preview not available: %v %s", e, out)
	}
	for _, setting := range []string{"server signing = mandatory", "server min protocol = SMB3_00", "interfaces = 127.0.0.1/8", "bind interfaces only = yes", "smb ports = 14445", "read only = yes", "guest ok = no", "valid users = fixture-user", "map to guest = never", "path = " + share} {
		if !bytes.Contains(out, []byte(setting)) {
			t.Fatalf("missing %s", setting)
		}
	}
	for _, bad := range []string{"--username=root", "--username=fixture-user\nread only=no", "--port=445", "--share-dir=" + state} {
		index := 3
		if strings.HasPrefix(bad, "--port=") {
			index = 4
		}
		if strings.HasPrefix(bad, "--share-dir=") {
			index = 1
		}
		mutated := append([]string(nil), args...)
		mutated[index] = bad
		if _, e := run(mutated); e == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
