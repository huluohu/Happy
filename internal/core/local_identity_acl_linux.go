//go:build linux

package core

import (
	"golang.org/x/sys/unix"
	"os"
)

func localDescriptorACL(file *os.File) bool {
	var fs unix.Statfs_t
	if unix.Fstatfs(int(file.Fd()), &fs) != nil {
		return false
	}
	// Preserve the existing filesystem allowlist before querying attributes.
	switch fs.Type {
	case unix.EXT4_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.TMPFS_MAGIC, unix.OVERLAYFS_SUPER_MAGIC:
	default:
		return false
	}
	_, access := unix.Fgetxattr(int(file.Fd()), "system.posix_acl_access", nil)
	_, defaultACL := unix.Fgetxattr(int(file.Fd()), "system.posix_acl_default", nil)
	return localACLObservationAllowed(int64(fs.Type), access, defaultACL, linuxTmpfsACLCompiledOut)
}

func localACLObservationAllowed(fs int64, access, defaultACL error, proof func() bool) bool {
	switch fs {
	case unix.EXT4_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.TMPFS_MAGIC, unix.OVERLAYFS_SUPER_MAGIC:
	default:
		return false
	}
	if access == unix.ENODATA && defaultACL == unix.ENODATA {
		return true
	}
	// Positive attributes (including zero length), mixed results, other errors,
	// and other filesystems must not even request a permissive proof.
	return fs == unix.TMPFS_MAGIC && access == unix.EOPNOTSUPP && defaultACL == unix.EOPNOTSUPP && proof()
}
