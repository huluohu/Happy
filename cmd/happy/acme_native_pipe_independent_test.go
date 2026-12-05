//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"happy.local/happy/internal/core"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestIndependentActualNativeFinalStdoutPipeLoss(t *testing.T) {
	input, vault := acmeCLIInput(t)
	m, s := acmePTY(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRcloneCLIHelperProcess$", "--", "--acme-prepare-input="+input)
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	cmd.Stdin = s
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	var plan struct {
		Plan core.ACMENativePreparePlan `json:"plan"`
	}
	if e = json.NewDecoder(stdout).Decode(&plan); e != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal(e)
	}
	if e = stdout.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e = io.WriteString(m, plan.Plan.ID+"\n"); e != nil {
		t.Fatal(e)
	}
	e = cmd.Wait()
	if e == nil || ctx.Err() != nil {
		t.Fatal("pipe loss not bounded failure", e, ctx.Err())
	}
	status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGPIPE {
		t.Fatalf("unexpected pipe outcome: %v %v %s", e, status, stderr.String())
	}
	t.Logf("actual stdout loss: signal=%v, result unreceived; no outcome_unknown stderr code asserted", status.Signal())
	h, e := core.OpenACMENativePrepared(context.Background(), input)
	if e != nil {
		t.Fatal("key-only commit not recoverable", e)
	}
	h.Close()
	file := filepath.Join(vault, "native-prepared.json")
	before, e := os.ReadFile(file)
	if e != nil {
		t.Fatal(e)
	}
	called := false
	if e = executeACMEPrepare(context.Background(), input, io.Discard, func(context.Context, core.ACMENativePreparePlan) bool { called = true; return true }); e == nil || called {
		t.Fatal("pipe loss retried creation", e)
	}
	after, e := os.ReadFile(file)
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("receipt changed", e)
	}
}
