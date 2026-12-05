//go:build linux

package core

import (
	"os"

	"golang.org/x/sys/unix"
)

func lockMCPProtectedRoot(root *os.Root) (*os.File, error) {
	dir, e := root.Open(".")
	if e != nil {
		return nil, fail("mcp_protected_configuration")
	}
	if unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		dir.Close()
		return nil, fail("mcp_protected_busy")
	}
	return dir, nil
}
