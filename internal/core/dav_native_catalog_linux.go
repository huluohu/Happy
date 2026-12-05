//go:build linux

package core

import (
	"os"

	"golang.org/x/sys/unix"
)

func lockNativeDAVCatalog(root *os.Root) (*os.File, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, ErrNativeDAVCatalogChanged
	}
	if unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		dir.Close()
		return nil, ErrNativeDAVCatalogChanged
	}
	return dir, nil
}
