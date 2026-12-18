package native

import (
	"encoding/binary"
	"errors"
	"os"
	"strconv"
	"syscall"
)

const (
	baiduACLWireSize = 4 + 5*8
	baiduACLAccess   = "system.posix_acl_access"
	baiduACLDefault  = "system.posix_acl_default"
	baiduACLVersion  = 2
	baiduACLNoID     = ^uint32(0)
	baiduTmpFS       = 0x01021994
	baiduRamFS       = 0x858458f6
)

type baiduACLXattr struct {
	Bytes       [baiduACLWireSize + 1]byte
	Size        int
	Absent      bool
	Unsupported bool
}

func baiduAbsentACL(x baiduACLXattr, fsType uint64) bool {
	return x.Absent || x.Unsupported && (fsType == baiduTmpFS || fsType == baiduRamFS)
}

// A closed stock ACL, not an ACL interpreter. Linux canonical ordering and
// the exact mask must match; an extra, dormant or duplicate entry is refused.
func baiduExactStockACL(a []byte, uid uint32, rights uint16) bool {
	if len(a) != baiduACLWireSize || uid == 0 || uid == baiduACLNoID || (rights != 4 && rights != 5) ||
		binary.LittleEndian.Uint32(a[:4]) != baiduACLVersion {
		return false
	}
	for i, e := range [...]struct {
		tag, perm uint16
		id        uint32
	}{
		{1, rights, baiduACLNoID}, // owner root
		{2, rights, uid},          // only approved service UID
		{4, 0, baiduACLNoID},      // owning group: no permissions
		{16, rights, baiduACLNoID},
		{32, 0, baiduACLNoID},
	} {
		p := a[4+i*8 : 12+i*8]
		if binary.LittleEndian.Uint16(p[:2]) != e.tag || binary.LittleEndian.Uint16(p[2:4]) != e.perm ||
			binary.LittleEndian.Uint32(p[4:]) != e.id {
			return false
		}
	}
	return true
}

// Independent installation pins and same-manager process evidence live in
// the caller. Here an exact ACL or the exact service-owner fallback can
// prove this inode's access shape only; chmod and owner alone prove neither.
func baiduStockCredentialAccess(s syscall.Stat_t, fsType uint64, access, defaults baiduACLXattr, uid, gid uint32, directory bool) bool {
	if uid == 0 || gid == 0 || uid == baiduACLNoID || gid == baiduACLNoID || !baiduAbsentACL(defaults, fsType) {
		return false
	}
	kind, own, aclMode, rights := uint32(syscall.S_IFREG), uint32(0400), uint32(0440), uint16(4)
	if directory {
		kind, own, aclMode, rights = syscall.S_IFDIR, 0500, 0550, 5
	}
	if s.Mode == kind|own && s.Uid == uid && s.Gid == gid {
		return baiduAbsentACL(access, fsType)
	}
	if s.Mode != kind|aclMode || s.Uid != 0 || s.Gid != 0 ||
		access.Absent || access.Unsupported || access.Size != baiduACLWireSize ||
		(directory && !defaults.Absent) {
		return false
	}
	return baiduExactStockACL(access.Bytes[:access.Size], uid, rights)
}

func baiduReadHeldACL(path, name string) (out baiduACLXattr, ok bool) {
	n, err := syscall.Getxattr(path, name, out.Bytes[:])
	switch {
	case errors.Is(err, syscall.ENODATA):
		out.Absent = true
	case errors.Is(err, syscall.EOPNOTSUPP):
		out.Unsupported = true
	case err == nil && n > 0 && n <= baiduACLWireSize:
		out.Size = n
	default:
		return baiduACLXattr{}, false
	}
	return out, true
}

// Linux fgetxattr on O_PATH is not usable on our lowest supported kernels.
// Follow only the magic link for this locked FD from the actual procfs;
// there is no caller path and no credential content read or pathname reopen.
func baiduStockACLForHeldFD(f *os.File, observed syscall.Stat_t) (access, defaults baiduACLXattr, ok bool) {
	if f == nil {
		return
	}
	proc := "/proc/" + strconv.Itoa(os.Getpid()) + "/fd"
	var fs syscall.Statfs_t
	if syscall.Statfs(proc, &fs) != nil || fs.Type != baiduLinuxProcFS {
		return
	}
	conn, err := f.SyscallConn()
	if err != nil {
		return
	}
	err = conn.Control(func(n uintptr) {
		path := proc + "/" + strconv.FormatUint(uint64(n), 10)
		var before, after syscall.Stat_t
		if syscall.Fstat(int(n), &before) != nil || !baiduFDStatSame(observed, before) {
			return
		}
		var found bool
		access, found = baiduReadHeldACL(path, baiduACLAccess)
		if !found {
			return
		}
		defaults, found = baiduReadHeldACL(path, baiduACLDefault)
		ok = found && syscall.Fstat(int(n), &after) == nil && baiduFDStatSame(before, after)
	})
	return access, defaults, err == nil && ok
}

func admitBaiduStockCredentialDir(f *os.File, pin baiduCredentialDirPin, uid, gid uint32) bool {
	if pin.Inode == 0 || pin.Mount == 0 {
		return false
	}
	s, fs, m, ok := baiduFDStat(f)
	if !ok || fs.Flags&baiduStatFSReadonly == 0 {
		return false
	}
	if (baiduCredentialDirPin{uint64(s.Dev), uint64(s.Ino), m, s.Uid, s.Gid, s.Mode & 07777}) != pin {
		return false
	}
	access, defaults, ok := baiduStockACLForHeldFD(f, s)
	return ok && baiduStockCredentialAccess(s, uint64(fs.Type), access, defaults, uid, gid, true)
}
