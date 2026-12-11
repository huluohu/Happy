//go:build linux

package main

import (
	"os/exec"
	"runtime"
	"syscall"
)

func frpPeerKilledBySignal(err error) bool {
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ProcessState == nil {
		return false
	}
	status, ok := exit.ProcessState.Sys().(syscall.WaitStatus)
	return ok && status.Signaled() && status.Signal() == syscall.SIGKILL
}

func pinFRPPeerChild(cmd *exec.Cmd) func() {
	// Linux relates Pdeathsig to the OS thread that called fork, not just
	// the Go process. Keep that thread for the entire child lifetime, even
	// though Wait and the credential watcher can run on other threads.
	runtime.LockOSThread()
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return runtime.UnlockOSThread
}
