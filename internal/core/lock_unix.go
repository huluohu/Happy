//go:build darwin || linux || freebsd

package core

import (
	"os"
	"syscall"
)

func lockState(path string) (*os.File, error) {
	f, e := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, fail("state_locked")
	}
	return f, nil
}
