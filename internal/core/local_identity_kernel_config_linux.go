//go:build linux

package core

import (
	"golang.org/x/sys/unix"
	"os"
)

const linuxKernelConfigResolve = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS
const linuxKernelConfigStatxMask = unix.STATX_TYPE | unix.STATX_MODE | unix.STATX_INO | unix.STATX_MNT_ID

type linuxKernelConfigFD struct {
	FS                 int64
	Mode               uint16
	Ino                uint64
	MountID            uint64
	Mask               uint32
	DevMajor, DevMinor uint32
}

// The private constituent-test seam has no global mutable hooks. Production
// always supplies these exact syscalls, a verified /proc FD, and config.gz.
type linuxKernelConfigOps struct {
	facts   func(int) (linuxKernelConfigFD, error)
	openat2 func(int, string, *unix.OpenHow) (int, error)
}

func linuxKernelRootValid(f linuxKernelConfigFD) bool {
	return f.Mask&linuxKernelConfigStatxMask == linuxKernelConfigStatxMask && f.MountID != 0 && f.FS == unix.PROC_SUPER_MAGIC && f.Mode&unix.S_IFMT == unix.S_IFDIR && f.Ino == 1
}
func linuxKernelConfigValid(root, f linuxKernelConfigFD) bool {
	return linuxKernelRootValid(root) && f.Mask&linuxKernelConfigStatxMask == linuxKernelConfigStatxMask && f.MountID != 0 && f.FS == unix.PROC_SUPER_MAGIC && f.Mode == unix.S_IFREG|0444 && f.MountID == root.MountID && f.DevMajor == root.DevMajor && f.DevMinor == root.DevMinor
}
func linuxKernelConfigFacts(fd int) (linuxKernelConfigFD, error) {
	var fs unix.Statfs_t
	if e := unix.Fstatfs(fd, &fs); e != nil {
		return linuxKernelConfigFD{}, e
	}
	var sx unix.Statx_t
	if e := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, linuxKernelConfigStatxMask, &sx); e != nil {
		return linuxKernelConfigFD{}, e
	}
	// Statfs.Type is architecture dependent (32/64 bits). Normalize explicitly.
	return linuxKernelConfigFD{int64(fs.Type), sx.Mode, sx.Ino, sx.Mnt_id, sx.Mask, sx.Dev_major, sx.Dev_minor}, nil
}
func linuxOpenKernelConfigAt(root int, name string, openat2 func(int, string, *unix.OpenHow) (int, error)) (*os.File, error) {
	fd, e := openat2(root, name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK, Resolve: linuxKernelConfigResolve})
	if e != nil {
		return nil, e
	} // Unsupported or denied openat2 has no fallback.
	return os.NewFile(uintptr(fd), "kernel-config"), nil
}
func linuxTmpfsACLProofAt(root int, before linuxKernelConfigFD, ops linuxKernelConfigOps) bool {
	if !linuxKernelRootValid(before) {
		return false
	}
	file, e := linuxOpenKernelConfigAt(root, "config.gz", ops.openat2)
	if e != nil || file == nil {
		return false
	}
	defer file.Close()
	fd := int(file.Fd())
	config, e := ops.facts(fd)
	if e != nil || !linuxKernelConfigValid(before, config) {
		return false
	}
	// Read the exact validated FD while both descriptors remain held. Never
	// reopen by name, use fdinfo fallback, or cache proof across observations.
	proof, e := parseLinuxTmpfsACLProof(file)
	if e != nil || !proof.TmpfsACLAbsent {
		return false
	}
	rootAfter, e := ops.facts(root)
	if e != nil || rootAfter != before {
		return false
	}
	configAfter, e := ops.facts(fd)
	return e == nil && configAfter == config
}
func linuxTmpfsACLCompiledOut() bool {
	root, e := unix.Open("/proc", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return false
	}
	defer unix.Close(root)
	before, e := linuxKernelConfigFacts(root)
	if e != nil || !linuxKernelRootValid(before) {
		return false
	}
	return linuxTmpfsACLProofAt(root, before, linuxKernelConfigOps{facts: linuxKernelConfigFacts, openat2: unix.Openat2})
}
