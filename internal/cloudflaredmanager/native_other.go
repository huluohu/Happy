//go:build !linux

package cloudflaredmanager

import (
	"os"
	"os/exec"
)

func nativeBinary(*os.File) error                { return ErrUnavailable }
func nativeELF([20]byte) bool                    { return false }
func duplicateBinary(*os.File) (*os.File, error) { return nil, ErrUnavailable }
func sealedConfig([]byte) (*os.File, error)      { return nil, ErrUnavailable }
func prepareProcess(*exec.Cmd) error             { return ErrUnavailable }
func killProcessGroup(*exec.Cmd)                 {}

func awaitProcessExit(*exec.Cmd) error { return ErrUnavailable }

func openBinaryDescriptor(string) (*os.File, error) { return nil, ErrUnavailable }
