//go:build linux

package main

import (
	"os/exec"
	"runtime"
	"syscall"
)

func pinFRPPeerChild(cmd *exec.Cmd) func() {
	// Linux relates Pdeathsig to the OS thread that called fork, not just
	// the Go process. Keep that thread for the entire child lifetime, even
	// though Wait and the credential watcher can run on other threads.
	runtime.LockOSThread()
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return runtime.UnlockOSThread
}
