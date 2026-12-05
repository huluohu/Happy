//go:build linux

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

func TestIndependentACMEPrepareAfterPositionalCannotStartServer(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "unintended-state")
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	listen := l.Addr().String()
	l.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRcloneCLIHelperProcess$", "--", "--data="+data, "--listen="+listen, "unexpected-positional", "--acme-prepare-input="+filepath.Join(dir, "not-read"))
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "acme_prepare_conflict") {
		t.Errorf("exclusive native request fell through: error=%v output=%s", err, out)
	}
	if _, err = os.Stat(data); !os.IsNotExist(err) {
		t.Errorf("unintended service state created: %v", err)
	}
}
