//go:build linux

package core

import (
	"golang.org/x/sys/unix"
	"os"
)

func acmeVaultLock(root *os.Root, create bool) (*os.File, error) {
	mode := os.O_RDWR | unix.O_NONBLOCK | unix.O_NOFOLLOW
	if create {
		mode |= os.O_CREATE
	}
	f, e := root.OpenFile("vault.lock", mode, 0600)
	if e != nil {
		return nil, e
	}
	st, e := f.Stat()
	if e != nil || !localPrivateFile(f, st) {
		f.Close()
		return nil, fail("acme_vault_custody")
	}
	if e = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		f.Close()
		return nil, fail("acme_vault_locked")
	}
	named, e := root.Lstat("vault.lock")
	if e != nil || !os.SameFile(st, named) {
		f.Close()
		return nil, fail("acme_vault_custody")
	}
	return f, nil
}
