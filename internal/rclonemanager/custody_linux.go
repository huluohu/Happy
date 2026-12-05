//go:build linux

package rclonemanager

import (
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"syscall"
)

func lockRoot(root string) (*os.File, error) {
	p := filepath.Join(root, ".lock")
	if s, e := os.Lstat(p); e == nil && (!s.Mode().IsRegular() || s.Mode().Perm() != 0600) {
		return nil, ErrUnavailable
	}
	f, e := os.OpenFile(p, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, ErrUnavailable
	}
	if unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		f.Close()
		return nil, ErrConflict
	}
	return f, nil
}
func unlockRoot(f *os.File) error {
	if f == nil {
		return nil
	}
	return f.Close()
}

func ownedByProcess(s os.FileInfo) bool {
	v, ok := s.Sys().(*syscall.Stat_t)
	return ok && int(v.Uid) == os.Geteuid()
}

func trustedBinaryOwner(s os.FileInfo) bool {
	v, ok := s.Sys().(*syscall.Stat_t)
	return ok && (int(v.Uid) == os.Geteuid() || v.Uid == 0)
}
