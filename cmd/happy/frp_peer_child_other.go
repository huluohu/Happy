//go:build !linux

package main

import "os/exec"

func frpPeerKilledBySignal(error) bool { return false }

func pinFRPPeerChild(*exec.Cmd) func() { return func() {} }
