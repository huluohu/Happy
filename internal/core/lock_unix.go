//go:build darwin || linux || freebsd

package core

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

// A Linux first-state lock is durable and is always left by normal startup
// or local owner setup. Take a shared directory flock only while it is first
// opened: the policy import side takes the exclusive directory flock and
// refuses the presence of any state lock. Lock order: directory, then state,
// both nonblocking. Release the directory as soon as the state lock is held.
func firstStatePublication(path string) (*os.File, error) {
	if runtime.GOOS != "linux" || filepath.Base(path) != "state.json" {
		return nil, nil
	}
	if _, err := os.Lstat(path + ".lock"); !os.IsNotExist(err) {
		return nil, nil
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(dir.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		dir.Close()
		return nil, fail("state_locked")
	}
	return dir, nil
}

func lockState(path string) (*os.File, error) {
	first, e := firstStatePublication(path)
	if e != nil {
		return nil, e
	}
	if first != nil {
		defer first.Close()
	}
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
