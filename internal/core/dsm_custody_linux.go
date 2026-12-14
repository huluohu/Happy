//go:build linux

package core

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"
)

// Require affirmative read access as well as an explicit denial of writes.
// Unsupported queries or filters denying every call are not evidence.
func dsmAccessDenied(read, write error) bool { return read == nil && write == unix.EACCES }

func dsmNoAppWrite(f *os.File) bool {
	if os.Getuid() == 0 || os.Geteuid() == 0 || !localDescriptorACL(f) {
		return false
	}
	defer runtime.KeepAlive(f)
	fd := int(f.Fd())
	// Do not infer absence of a vendor ACL from POSIX permission bits. Refuse
	// also when extended attributes cannot be enumerated or are unclassified.
	if n, e := unix.Flistxattr(fd, nil); e != nil || n != 0 {
		return false
	}
	const flags = unix.AT_EMPTY_PATH | unix.AT_EACCESS
	return dsmAccessDenied(unix.Faccessat2(fd, "", unix.R_OK, flags), unix.Faccessat2(fd, "", unix.W_OK, flags))
}

func dsmSystemAncestors(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		info, e := os.Lstat(dir)
		if e != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return false
		}
		if uid, ok := localOwner(info); !ok || uid != 0 {
			return false
		}
		f, e := os.Open(dir)
		if e != nil {
			return false
		}
		actual, err := f.Stat()
		good := err == nil && os.SameFile(info, actual) && dsmNoAppWrite(f)
		if f.Close() != nil || !good {
			return false
		}
		if dir == "/" {
			return true
		}
	}
}

// The DSM interpreter is a host dependency. Permit a system-managed final
// interpreter link but do not follow an unchecked directory or link chain.
func dsmInterpreter() bool {
	path := "/usr/bin/python3"
	for depth := 0; depth < 8; depth++ {
		if !dsmSystemAncestors(path) {
			return false
		}
		st, e := os.Lstat(path)
		if e != nil {
			return false
		}
		if st.Mode()&os.ModeSymlink == 0 {
			f, ok := dsmSystemFile(path, 0755, 128<<20)
			return ok && f.Close() == nil
		}
		if uid, ok := localOwner(st); !ok || uid != 0 {
			return false
		}
		dest, e := os.Readlink(path)
		if e != nil {
			return false
		}
		if !filepath.IsAbs(dest) {
			dest = filepath.Dir(path) + "/" + dest
		}
		if filepath.Clean(dest) != dest {
			return false
		}
		path = dest
	}
	return false
}

func (plan DSMNativeReviewPlan) trustedRuntime() bool {
	if !trustedDSMReviewTools(plan.ToolRoot, plan.ReadbackSHA256) {
		return false
	}
	reader, ok := dsmSystemFile(plan.Reader, 0755, 64<<20)
	return ok && reader.Close() == nil
}

type dsmMountIdentity struct{ device, inode, mount uint64 }

func dsmMountOf(f *os.File) (dsmMountIdentity, bool) {
	defer runtime.KeepAlive(f)
	var stat unix.Statx_t
	const mask = unix.STATX_MNT_ID_UNIQUE | unix.STATX_INO
	if unix.Statx(int(f.Fd()), "", unix.AT_EMPTY_PATH, mask, &stat) != nil ||
		stat.Mask&mask != mask || stat.Ino == 0 || stat.Mnt_id == 0 {
		return dsmMountIdentity{}, false
	}
	id := dsmMountIdentity{unix.Mkdev(stat.Dev_major, stat.Dev_minor), stat.Ino, stat.Mnt_id}
	return id, id.device != 0
}

// A bind mount can supply a new mount ID for the same directory.
func (a dsmMountIdentity) separate(b dsmMountIdentity) bool {
	return a.device != b.device || a.inode != b.inode
}

func dsmOpenRoot(path string) *os.File {
	root, e := openLocalPrivateInputRoot(path)
	if e != nil {
		return nil
	}
	defer root.Close()
	f, e := siteOpen(root, ".")
	if e != nil {
		return nil
	}
	return f
}

func dsmNamedRoot(f *os.File, path string) (dsmMountIdentity, bool) {
	info, e := f.Stat()
	if e != nil || !privateFileDirectory(info) || !localDescriptorACL(f) {
		return dsmMountIdentity{}, false
	}
	current := dsmOpenRoot(path)
	if current == nil {
		return dsmMountIdentity{}, false
	}
	defer current.Close()
	first, ok := dsmMountOf(f)
	named, valid := dsmMountOf(current)
	return first, ok && valid && first == named
}

func (in DSMRelocationInput) stagedIdentity() (dsmMountIdentity, bool) {
	if in.staged == nil || sha256.Sum256([]byte(in.stagedPath)) != in.Target.Directory {
		return dsmMountIdentity{}, false
	}
	id, ok := dsmNamedRoot(in.staged, in.stagedPath)
	classic, e := dlnaMountID(in.staged)
	return id, ok && e == nil && classic == in.Target.MountID && id.device == in.Target.Device && id.inode == in.Target.Inode
}

// store is the already pinned private-files-v1 descriptor, NOT the root.
// Resolve its parent from the descriptor while the enrollment callback owns
// the lock. Require both root names and unique mount identities before and
// after the live read. The target was held before launching the Python check.
func dsmCompareRoots(store *os.File, registered string, scope MountedFolderMediaReviewScope, in DSMRelocationInput, read func() bool) (uint64, uint64, bool) {
	if store == nil || read == nil {
		return 0, 0, false
	}
	defer runtime.KeepAlive(store)
	fd, e := unix.Openat(int(store.Fd()), "..", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if e != nil {
		return 0, 0, false
	}
	original := os.NewFile(uintptr(fd), "original-media")
	defer original.Close()
	observe := func() (dsmMountIdentity, dsmMountIdentity, bool) {
		source, ok := dsmNamedRoot(original, registered)
		live, bound := dsmMountOf(store)
		expected := dsmMountIdentity{unix.Mkdev(scope.DeviceMajor, scope.DeviceMinor), scope.Inode, scope.MountID}
		if !ok || !bound || live != expected || source.device != live.device || source.mount != live.mount {
			return source, dsmMountIdentity{}, false
		}
		target, valid := in.stagedIdentity()
		return source, target, valid && source.separate(target) && live.separate(target)
	}
	before, stage, ok := observe()
	if !ok || !read() {
		return 0, 0, false
	}
	after, again, verified := observe()
	return before.inode, stage.mount, verified && before == after && stage == again
}
