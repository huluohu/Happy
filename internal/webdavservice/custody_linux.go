//go:build linux

package webdavservice

import (
	"golang.org/x/sys/unix"
	"os"
)

// Fail closed on unsupported ACL observations. Matches the existing core
// filesystem allowlist, without importing core or relaxing its custody checks.
func privateDescriptor(f *os.File, dir bool) bool {
	info, e := f.Stat()
	if e != nil {
		return false
	}
	st, ok := info.Sys().(*unix.Stat_t)
	if !ok { // os uses syscall.Stat_t, use descriptor's native observation instead.
		var native unix.Stat_t
		if unix.Fstat(int(f.Fd()), &native) != nil {
			return false
		}
		st = &native
	}
	if st.Uid != uint32(os.Geteuid()) {
		return false
	}
	if dir {
		if info.Mode() != os.ModeDir|0700 {
			return false
		}
	} else {
		if info.Mode() != 0600 || st.Nlink != 1 {
			return false
		}
	}
	var fs unix.Statfs_t
	if unix.Fstatfs(int(f.Fd()), &fs) != nil {
		return false
	}
	switch fs.Type {
	case unix.EXT4_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.TMPFS_MAGIC, unix.OVERLAYFS_SUPER_MAGIC:
	default:
		return false
	}
	_, a := unix.Fgetxattr(int(f.Fd()), "system.posix_acl_access", nil)
	_, d := unix.Fgetxattr(int(f.Fd()), "system.posix_acl_default", nil)
	return a == unix.ENODATA && d == unix.ENODATA
}

// Publish a fully verified recovery without ever replacing a destination.
func publishCommittedRecoveryDir(stage, target *os.File, name string) error {
	return unix.Renameat2(int(stage.Fd()), name, int(target.Fd()), name, unix.RENAME_NOREPLACE)
}
