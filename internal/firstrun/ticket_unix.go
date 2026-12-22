//go:build unix

package firstrun

import (
	"os"
	"syscall"
)

// ticketPrivate accepts only a single-link regular file of the running user.
func ticketPrivate(info os.FileInfo) bool {
	if info == nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return false
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	return ok && owner.Nlink == 1 && uint64(owner.Uid) == uint64(os.Geteuid())
}
