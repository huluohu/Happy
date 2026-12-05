//go:build linux || darwin

package core

import (
	"os"
	"syscall"
)

func existingFolderReadLock(root *os.Root) (*os.File, error) {
	lock, e := siteOpen(root, "state.json.lock")
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		lock.Close()
		return nil, fail("state_locked")
	}
	return lock, nil
}
