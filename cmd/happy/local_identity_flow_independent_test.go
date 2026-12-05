//go:build linux

package main

import (
	"context"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestIndependentInteractiveFlowStoppedChild(t *testing.T) {
	if os.Getenv("HAPPY_OWNED_FLOW_CHILD") != "1" {
		return
	}
	terminal := os.NewFile(3, "owned-flow-tty")
	defer terminal.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := readInteractiveLine(ctx, terminal, "Hidden owned flow fixture: ", 1024, true, time.Now().Add(400*time.Millisecond))
	fmt.Printf("returned:%v elapsed:%v\n", err, time.Since(start))
	if err == nil {
		os.Exit(3)
	}
	if time.Since(start) > time.Second {
		os.Exit(4)
	}
	os.Exit(0)
}
func TestIndependentInteractiveFlowStoppedCancellation(t *testing.T) {
	m, s := acmePTY(t)
	_ = m
	original, e := interactiveTermios(int(s.Fd()))
	if e != nil {
		t.Fatal(e)
	}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, s.Fd(), uintptr(unix.TCXONC), uintptr(unix.TCOOFF))
	if errno != 0 {
		t.Fatal(errno)
	}
	defer func() {
		unix.Syscall(unix.SYS_IOCTL, s.Fd(), uintptr(unix.TCXONC), uintptr(unix.TCOON))
		setInteractiveTermios(int(s.Fd()), original)
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestIndependentInteractiveFlowStoppedChild$")
	cmd.Env = append(os.Environ(), "HAPPY_OWNED_FLOW_CHILD=1")
	cmd.ExtraFiles = []*os.File{s}
	out, e := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("handled context cancellation did not return before outer hard timeout; stopped-output terminal blocked read/restore path: %s", out)
	}
	if e != nil {
		t.Fatal(e, string(out))
	}
	restored, e := interactiveTermios(int(s.Fd()))
	if e != nil || *restored != *original {
		t.Fatal("terminal mode not restored", e)
	}
	t.Logf("bounded cancellation result: %s", out)
}
