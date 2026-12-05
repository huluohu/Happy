//go:build linux

package main

import (
	"bytes"
	"context"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestIndependentInteractiveHangupFailsClosed(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	policy := filepath.Join(dir, "policy.json")
	if e := os.WriteFile(policy, []byte(`{"version":1,"source":"owned hangup fixture","license":"CC0","entries":["known rejected synthetic phrase"]}`), 0600); e != nil {
		t.Fatal(e)
	}
	m, s := acmePTY(t)
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRcloneCLIHelperProcess$", "--", "-data", dir, "-identity-action", "initialize-interactive", "-password-policy", policy)
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	cmd.Stdin = s
	var out, errout bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errout
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	waited := false
	defer func() {
		if !waited {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	var transcript []byte
	until := func(needle string) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for !bytes.Contains(transcript, []byte(needle)) {
			if time.Now().After(deadline) {
				t.Fatal("prompt timeout", needle)
			}
			var ready unix.FdSet
			ready.Set(int(m.Fd()))
			tv := unix.NsecToTimeval((50 * time.Millisecond).Nanoseconds())
			n, e := unix.Select(int(m.Fd())+1, &ready, nil, nil, &tv)
			if e == unix.EINTR {
				continue
			}
			if e != nil {
				t.Fatal(e)
			}
			if n == 0 {
				continue
			}
			b := make([]byte, 4096)
			n, e = unix.Read(int(m.Fd()), b)
			if e != nil || n == 0 {
				t.Fatal("tty read", e)
			}
			transcript = append(transcript, b[:n]...)
		}
	}
	until("Username: ")
	m.Write([]byte("hangup-owner\n"))
	until("Display name: ")
	m.Write([]byte("Hangup fixture\n"))
	until("New password (hidden): ")
	hidden, e := unix.IoctlGetTermios(int(s.Fd()), unix.TCGETS)
	if e != nil || hidden.Lflag&(unix.ECHO|unix.ECHONL) != 0 {
		t.Fatal("not hidden", e)
	}
	secret := []byte("owned-secret-before-physical-hangup")
	if _, e = m.Write(secret); e != nil {
		t.Fatal(e)
	}
	if e = m.Close(); e != nil {
		t.Fatal(e)
	}
	e = cmd.Wait()
	waited = true
	if e == nil || ctx.Err() != nil {
		t.Fatal("hangup did not fail promptly", e, ctx.Err())
	}
	if out.Len() != 0 {
		t.Fatalf("hangup emitted public plan/job: %s", out.String())
	}
	if bytes.Contains(errout.Bytes(), secret) || bytes.Contains(transcript, secret) {
		t.Fatal("hangup leaked secret")
	}
	if _, e = os.Stat(filepath.Join(dir, "state.json")); !os.IsNotExist(e) {
		t.Fatal("hangup persisted identity", e)
	}
	t.Logf("physical PTY hangup rejected without plan/write: %s", errout.String())
}
