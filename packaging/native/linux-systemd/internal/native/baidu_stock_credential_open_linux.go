package native

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

const (
	baiduLinuxOPath  = 0x200000 // Linux O_PATH; amd64/arm64.
	baiduLinuxProcFS = 0x9fa0
	baiduProfileLeaf = "baidu-profile"
	baiduAppKeyLeaf  = "baidu-app-key"
)

func openBaiduFDAt(dir *os.File, leaf string, flags int) (*os.File, error) {
	if dir == nil || leaf == "" || leaf == "." || leaf == ".." || strings.ContainsAny(leaf, "/\x00") {
		return nil, errBaiduUnitRefused
	}
	rc, err := dir.SyscallConn()
	if err != nil {
		return nil, errBaiduUnitRefused
	}
	fd := -1
	var openErr error
	err = rc.Control(func(d uintptr) {
		fd, openErr = syscall.Openat(int(d), leaf, flags|syscall.O_CLOEXEC, 0)
	})
	if err != nil || openErr != nil || fd < 0 {
		if fd >= 0 {
			_ = syscall.Close(fd)
		}
		return nil, errBaiduUnitRefused
	}
	return os.NewFile(uintptr(fd), "happy-held-baidu-fd"), nil
}

func baiduFDStat(f *os.File) (syscall.Stat_t, syscall.Statfs_t, uint64, bool) {
	var stat, last syscall.Stat_t
	var fs syscall.Statfs_t
	var mount uint64
	var ok bool
	if f == nil {
		return stat, fs, 0, false
	}
	rc, err := f.SyscallConn()
	if err != nil {
		return stat, fs, 0, false
	}
	err = rc.Control(func(fd uintptr) {
		if syscall.Fstat(int(fd), &stat) != nil || stat.Ino == 0 || syscall.Fstatfs(int(fd), &fs) != nil {
			return
		}
		s, found := baiduBoundedProc("/proc/self/fdinfo/" + strconv.FormatUint(uint64(fd), 10))
		if !found {
			return
		}
		for _, line := range strings.Split(s, "\n") {
			if !strings.HasPrefix(line, "mnt_id:") {
				continue
			}
			n, e := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "mnt_id:")), 10, 64)
			if e != nil || n == 0 || mount != 0 {
				return
			}
			mount = n
		}
		ok = mount != 0 && syscall.Fstat(int(fd), &last) == nil && baiduFDStatSame(stat, last)
	})
	return stat, fs, mount, err == nil && ok
}

func baiduFDStatSame(a, b syscall.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid &&
		a.Size == b.Size && a.Nlink == b.Nlink && a.Ctim == b.Ctim
}

func baiduRootDirectory(f *os.File) bool {
	s, _, _, ok := baiduFDStat(f)
	return ok && s.Mode&syscall.S_IFMT == syscall.S_IFDIR && s.Mode&0022 == 0 && s.Uid == 0 && s.Gid == 0
}

func openBaiduStockCredentialDirectoryMetadata() (*os.File, error) {
	const flags = baiduLinuxOPath | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	fd, err := syscall.Open("/", flags, 0)
	if err != nil {
		return nil, errBaiduUnitRefused
	}
	root := os.NewFile(uintptr(fd), "happy-held-root")
	defer root.Close()
	if !baiduRootDirectory(root) {
		return nil, errBaiduUnitRefused
	}
	run, err := openBaiduFDAt(root, "run", flags)
	if err != nil {
		return nil, err
	}
	defer run.Close()
	if !baiduRootDirectory(run) {
		return nil, errBaiduUnitRefused
	}
	credentials, err := openBaiduFDAt(run, "credentials", flags)
	if err != nil {
		return nil, err
	}
	defer credentials.Close()
	if !baiduRootDirectory(credentials) {
		return nil, errBaiduUnitRefused
	}
	unit, err := openBaiduFDAt(credentials, baiduFixedUnit, flags)
	if err != nil {
		return nil, err
	}
	return unit, nil
}

func openBaiduFixedCredentialDirectory(pin baiduCredentialDirPin, uid, gid uint32) (*os.File, error) {
	unit, err := openBaiduStockCredentialDirectoryMetadata()
	if err != nil {
		return nil, err
	}
	if !admitBaiduStockCredentialDir(unit, pin, uid, gid) {
		_ = unit.Close()
		return nil, errBaiduUnitRefused
	}
	return unit, nil
}

// A held old FD may remain readable after the fixed installation path is
// replaced. Re-walk the closed path and refuse unless the independent pin
// still describes both handles; a moved/same-named slot cannot inherit it.
func baiduStillFixedCredentialDirectory(held *os.File, pin baiduCredentialDirPin, uid, gid uint32) bool {
	if !admitBaiduStockCredentialDir(held, pin, uid, gid) {
		return false
	}
	current, err := openBaiduFixedCredentialDirectory(pin, uid, gid)
	if err != nil {
		return false
	}
	defer current.Close()
	return admitBaiduStockCredentialDir(held, pin, uid, gid)
}

type baiduCredentialLeafObservation struct {
	Stat  syscall.Stat_t
	Mount uint64
}

func inspectBaiduCredentialLeaf(f *os.File, uid, gid uint32, limit int64) (baiduCredentialLeafObservation, bool) {
	s, fs, m, ok := baiduFDStat(f)
	o := baiduCredentialLeafObservation{s, m}
	if !ok || s.Mode&syscall.S_IFMT != syscall.S_IFREG || s.Nlink != 1 || s.Size <= 0 || s.Size > limit {
		return o, false
	}
	access, defaults, ok := baiduStockACLForHeldFD(f, s)
	return o, ok && baiduStockCredentialAccess(s, uint64(fs.Type), access, defaults, uid, gid, false)
}

// Re-open a regular file by its held O_PATH identifier, not its original
// directory name. Never follow arbitrary links: the freshly opened,
// kernel-generated /proc/<self>/fd dir is confirmed to be procfs first.
// Caller must have validated the read-only mount, actor and file metadata.
func readOpenBaiduCredentialLeaf(held *os.File, orig baiduCredentialLeafObservation) (*os.File, error) {
	if held == nil {
		return nil, errBaiduUnitRefused
	}
	fd, err := syscall.Open("/proc/"+strconv.Itoa(os.Getpid())+"/fd",
		baiduLinuxOPath|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errBaiduUnitRefused
	}
	proc := os.NewFile(uintptr(fd), "happy-proc-fds")
	defer proc.Close()
	if _, fs, _, ok := baiduFDStat(proc); !ok || fs.Type != baiduLinuxProcFS {
		return nil, errBaiduUnitRefused
	}
	rc, err := held.SyscallConn()
	if err != nil {
		return nil, errBaiduUnitRefused
	}
	var read *os.File
	var reopenErr error
	err = rc.Control(func(n uintptr) {
		var current syscall.Stat_t
		if syscall.Fstat(int(n), &current) != nil || current.Mode&syscall.S_IFMT != syscall.S_IFREG ||
			!baiduFDStatSame(orig.Stat, current) {
			reopenErr = errBaiduUnitRefused
			return
		}
		read, reopenErr = openBaiduFDAt(proc, strconv.FormatUint(uint64(n), 10), syscall.O_RDONLY|syscall.O_NONBLOCK)
	})
	if err != nil || reopenErr != nil || read == nil {
		if read != nil {
			_ = read.Close()
		}
		return nil, errBaiduUnitRefused
	}
	if s, _, m, ok := baiduFDStat(read); !ok || m != orig.Mount || !baiduFDStatSame(orig.Stat, s) {
		_ = read.Close()
		return nil, errBaiduUnitRefused
	}
	return read, nil
}

// Close both returned descriptors on scope exit. This creates read handles,
// but does not read bytes or mint approvals. Only the boxed executor may
// eventually read, with the original manager and descriptor observations.
func openBaiduFixedCredentialLeaves(directory *os.File, pin baiduCredentialDirPin, uid, gid uint32) (profile, key *os.File, err error) {
	if uid == 0 || gid == 0 || !baiduStillFixedCredentialDirectory(directory, pin, uid, gid) {
		return nil, nil, errBaiduUnitRefused
	}
	const flags = baiduLinuxOPath | syscall.O_NOFOLLOW
	p, err := openBaiduFDAt(directory, baiduProfileLeaf, flags)
	if err != nil {
		return nil, nil, err
	}
	defer p.Close()
	k, err := openBaiduFDAt(directory, baiduAppKeyLeaf, flags)
	if err != nil {
		return nil, nil, err
	}
	defer k.Close()
	po, a := inspectBaiduCredentialLeaf(p, uid, gid, 8192)
	ko, b := inspectBaiduCredentialLeaf(k, uid, gid, 4096)
	if !a || !b || po.Mount != pin.Mount || ko.Mount != pin.Mount ||
		uint64(po.Stat.Dev) != pin.Device || uint64(ko.Stat.Dev) != pin.Device || po.Stat.Ino == ko.Stat.Ino ||
		!baiduStillFixedCredentialDirectory(directory, pin, uid, gid) {
		return nil, nil, errBaiduUnitRefused
	}
	profile, err = readOpenBaiduCredentialLeaf(p, po)
	if err != nil {
		return nil, nil, err
	}
	key, err = readOpenBaiduCredentialLeaf(k, ko)
	checkedP, profileOK := inspectBaiduCredentialLeaf(profile, uid, gid, 8192)
	checkedK, keyOK := inspectBaiduCredentialLeaf(key, uid, gid, 4096)
	if err != nil || !profileOK || !keyOK ||
		checkedP.Mount != po.Mount || checkedK.Mount != ko.Mount ||
		!baiduFDStatSame(checkedP.Stat, po.Stat) || !baiduFDStatSame(checkedK.Stat, ko.Stat) ||
		!baiduStillFixedCredentialDirectory(directory, pin, uid, gid) {
		_ = profile.Close()
		if key != nil {
			_ = key.Close()
		}
		return nil, nil, errBaiduUnitRefused
	}
	return profile, key, nil
}
