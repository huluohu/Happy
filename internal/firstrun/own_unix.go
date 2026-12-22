//go:build unix

package firstrun

import (
	"os"
	"syscall"
)

// own makes a directory or regular file belong to the service account with the
// wanted mode. Nothing else about it changes.
func own(path string, uid, gid int, perm os.FileMode) error {
	info, e := os.Lstat(path)
	if e != nil {
		return e
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errInitPathsInvalid
	}
	if int(owner.Uid) != uid {
		if e = os.Lchown(path, uid, -1); e != nil {
			return e
		}
	}
	if int(owner.Gid) != gid {
		if e = os.Lchown(path, -1, gid); e != nil {
			return e
		}
	}
	if info.Mode().Perm() != perm {
		if e = os.Chmod(path, perm); e != nil {
			return e
		}
	}
	return nil
}
