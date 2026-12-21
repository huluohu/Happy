//go:build linux

package native

import (
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path"
	"sort"
	"strings"
)

// All target traversal starts at /, uses O_NOFOLLOW for every component, and
// checks each opened descriptor. No pathname canonicalization or shell exists.
type linuxFS struct {
	paths                   Paths
	owner                   Owner
	anchors                 map[string]ObjectIdentity
	privateRecoveryTransfer string
}

func linuxIdentity(fd int) (ObjectIdentity, error) {
	var s unix.Stat_t
	if e := unix.Fstat(fd, &s); e != nil {
		return ObjectIdentity{}, e
	}
	kind := "special"
	switch s.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		kind = "directory"
	case unix.S_IFREG:
		kind = "file"
	case unix.S_IFLNK:
		kind = "symlink"
	}
	return ObjectIdentity{Device: uint64(s.Dev), Inode: s.Ino, UID: s.Uid, GID: s.Gid, Mode: s.Mode & 07777, Kind: kind, Links: uint64(s.Nlink), Size: s.Size, ModifiedNS: s.Mtim.Sec*1e9 + s.Mtim.Nsec, ChangedNS: s.Ctim.Sec*1e9 + s.Ctim.Nsec}, nil
}
func linuxMount(fd int) (uint64, error) {
	var s unix.Statx_t
	if e := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &s); e != nil {
		return 0, e
	}
	if s.Mask&unix.STATX_MNT_ID == 0 {
		return 0, errors.New("mount_identity_unavailable")
	}
	return s.Mnt_id, nil
}
func linuxACL(fd int) error {
	for _, n := range []string{"system.posix_acl_access", "system.posix_acl_default"} {
		_, e := unix.Fgetxattr(fd, n, nil)
		if e == nil {
			return errors.New("extended_acl_rejected")
		}
		if !errors.Is(e, unix.ENODATA) {
			return fmt.Errorf("acl_unverified: %w", e)
		}
	}
	return nil
}
func linuxFilesystem(fd int) error {
	var s unix.Statfs_t
	if e := unix.Fstatfs(fd, &s); e != nil {
		return e
	}
	switch uint64(s.Type) {
	case unix.EXT4_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.XFS_SUPER_MAGIC:
		return nil
	}
	return errors.New("persistent_filesystem_required")
}
func (f *linuxFS) validate(fd int, name string, dev, mount uint64) (ObjectIdentity, error) {
	s, e := linuxIdentity(fd)
	if e != nil {
		return s, e
	}
	m, e := linuxMount(fd)
	if e != nil {
		return s, e
	}
	if s.Device != dev || m != mount {
		return s, errors.New("mount_crossing_rejected")
	}
	if e = linuxFilesystem(fd); e != nil {
		return s, e
	}
	if e = linuxACL(fd); e != nil {
		return s, e
	}
	if s.Kind != "directory" && s.Kind != "file" {
		return s, errors.New("special_file_rejected")
	}
	if s.Kind == "file" && s.Links != 1 {
		return s, errors.New("hardlink_rejected")
	}
	uid, gid := uint32(0), uint32(0)
	mode := uint32(0)
	if name == f.paths.Data || strings.HasPrefix(name, f.paths.Data+"/") {
		uid = f.owner.UID
		gid = f.owner.GID
		if f.privateRecoveryTransfer == f.paths.Data && s.UID == 0 && s.GID == 0 {
			uid, gid = 0, 0
		}
		mode = 0600
		if s.Kind == "directory" {
			mode = 0700
		}
	} else if name == f.paths.Control || strings.HasPrefix(name, f.paths.Control+"/") {
		mode = 0600
		if s.Kind == "directory" {
			mode = 0700
		}
	} else if name == path.Dir(f.paths.Releases) || name == f.paths.Releases || strings.HasPrefix(name, f.paths.Releases+"/") {
		mode = 0644
		mode = releaseObjectMode(f.paths.Releases, name, s.Kind)
	} else if name == f.paths.Activation || name == f.paths.Unit {
		mode = 0644
	}
	if s.UID != uid || s.GID != gid || s.Mode&07022 != 0 || (mode != 0 && s.Mode != mode) {
		return s, errors.New("owner_mode_rejected")
	}
	if anchor, ok := f.anchors[name]; ok && !sameObject(s, anchor) {
		return s, errors.New("descriptor_replacement_rejected")
	}
	return s, nil
}
func validAbsolute(n string) bool {
	return strings.HasPrefix(n, "/") && path.Clean(n) == n && !strings.ContainsRune(n, 0) && !strings.Contains(n, "\\")
}
func (f *linuxFS) open(n string) (int, ObjectIdentity, error) {
	if f.privateRecoveryTransfer != "" && n != f.privateRecoveryTransfer &&
		!strings.HasPrefix(n, f.privateRecoveryTransfer+"/") {
		return -1, ObjectIdentity{}, errors.New("outside_forward_recovery_stage")
	}
	if !validAbsolute(n) {
		return -1, ObjectIdentity{}, errors.New("unsafe_absolute_path")
	}
	fd, e := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return -1, ObjectIdentity{}, e
	}
	s, e := linuxIdentity(fd)
	if e != nil {
		unix.Close(fd)
		return -1, s, e
	}
	mount, e := linuxMount(fd)
	if e != nil {
		unix.Close(fd)
		return -1, s, e
	}
	s, e = f.validate(fd, "/", s.Device, mount)
	if e != nil {
		unix.Close(fd)
		return -1, s, e
	}
	dev := s.Device
	current := ""
	parts := strings.Split(strings.TrimPrefix(n, "/"), "/")
	if n == "/" {
		return fd, s, nil
	}
	for i, part := range parts {
		flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK
		if i < len(parts)-1 {
			flags |= unix.O_DIRECTORY
		}
		next, e := unix.Openat(fd, part, flags, 0)
		if e != nil {
			unix.Close(fd)
			return -1, ObjectIdentity{}, e
		}
		current += "/" + part
		ns, e := f.validate(next, current, dev, mount)
		if e != nil {
			unix.Close(next)
			unix.Close(fd)
			return -1, ns, e
		}
		var named unix.Stat_t
		e = unix.Fstatat(fd, part, &named, unix.AT_SYMLINK_NOFOLLOW)
		unix.Close(fd)
		if e != nil || uint64(named.Dev) != ns.Device || named.Ino != ns.Inode {
			unix.Close(next)
			return -1, ns, errors.New("descriptor_swap")
		}
		fd = next
		s = ns
	}
	return fd, s, nil
}
func (f *linuxFS) Open(n string) (*os.File, ObjectIdentity, error) {
	fd, s, e := f.open(n)
	if e != nil {
		return nil, s, e
	}
	if s.Kind != "file" {
		unix.Close(fd)
		return nil, s, errors.New("regular_file_required")
	}
	return os.NewFile(uintptr(fd), n), s, nil
}
func (f *linuxFS) Stat(n string) (ObjectIdentity, error) {
	fd, s, e := f.open(n)
	if e == nil {
		unix.Close(fd)
	}
	return s, e
}
func (f *linuxFS) parent(n string) (int, string, error) {
	if !validAbsolute(n) || n == "/" {
		return -1, "", errors.New("unsafe_target")
	}
	fd, s, e := f.open(path.Dir(n))
	if e != nil {
		return -1, "", e
	}
	if s.Kind != "directory" {
		unix.Close(fd)
		return -1, "", errors.New("parent_not_directory")
	}
	return fd, path.Base(n), nil
}
func (f *linuxFS) Create(n string, mode uint32) (file *os.File, err error) {
	parent, base, e := f.parent(n)
	if e != nil {
		return nil, e
	}
	defer unix.Close(parent)
	fd, e := unix.Openat(parent, base, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_CREAT|unix.O_EXCL, mode)
	if e != nil {
		return nil, e
	}
	// O_EXCL creation succeeded; later metadata errors cannot be a no-effect refusal.
	defer func() { err = changesApplied(err) }()
	if e = unix.Fchmod(fd, mode); e != nil {
		unix.Close(fd)
		return nil, e
	}
	s, e := linuxIdentity(fd)
	if e != nil || s.UID != 0 || s.GID != 0 || s.Kind != "file" || s.Links != 1 || s.Mode != mode {
		unix.Close(fd)
		return nil, errors.New("new_file_custody_failed")
	}
	return os.NewFile(uintptr(fd), n), nil
}
func (f *linuxFS) Mkdir(n string, mode uint32, owner Owner) (err error) {
	parent, base, e := f.parent(n)
	if e != nil {
		return e
	}
	defer unix.Close(parent)
	if e = unix.Mkdirat(parent, base, mode); e != nil {
		return e
	}
	// Creation has happened even when later descriptor/metadata work fails.
	defer func() { err = changesApplied(err) }()
	fd, e := unix.Openat(parent, base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	if e = unix.Fchmod(fd, mode); e != nil {
		return e
	}
	if owner.UID != 0 || owner.GID != 0 {
		if n != f.paths.Data || owner != f.owner {
			return errors.New("new_owner_target_invalid")
		}
		if e = unix.Fchown(fd, int(owner.UID), int(owner.GID)); e != nil {
			return e
		}
	}
	return uncertainOutcome(unix.Fsync(fd))
}
func (f *linuxFS) Names(n string) ([]string, error) {
	fd, s, e := f.open(n)
	if e != nil {
		return nil, e
	}
	if s.Kind != "directory" {
		unix.Close(fd)
		return nil, errors.New("not_directory")
	}
	d := os.NewFile(uintptr(fd), n)
	defer d.Close()
	names, e := d.Readdirnames(int(maxBackupEntries) + 1)
	if e != nil && e != io.EOF {
		return nil, e
	}
	if len(names) > int(maxBackupEntries) {
		return nil, errors.New("directory_entry_limit")
	}
	sort.Strings(names)
	return names, nil
}
func (f *linuxFS) Rename(a, b string, replace bool) error {
	ap, ab, e := f.parent(a)
	if e != nil {
		return e
	}
	defer unix.Close(ap)
	bp, bb, e := f.parent(b)
	if e != nil {
		return e
	}
	defer unix.Close(bp)
	if _, e = f.Stat(a); e != nil {
		return e
	}
	flags := uint(unix.RENAME_NOREPLACE)
	if replace {
		if _, e = f.Stat(b); e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
		flags = 0
	}
	return unix.Renameat2(ap, ab, bp, bb, flags)
}
func (f *linuxFS) Remove(n string, directory bool) error {
	if _, e := f.Stat(n); e != nil {
		return e
	}
	parent, base, e := f.parent(n)
	if e != nil {
		return e
	}
	defer unix.Close(parent)
	flags := 0
	if directory {
		flags = unix.AT_REMOVEDIR
	}
	return unix.Unlinkat(parent, base, flags)
}
func (f *linuxFS) SyncFile(fd *os.File) error { return uncertainOutcome(fd.Sync()) }
func (f *linuxFS) SyncDir(n string) error {
	fd, s, e := f.open(n)
	if e != nil {
		return uncertainOutcome(e)
	}
	defer unix.Close(fd)
	if s.Kind != "directory" {
		return uncertainOutcome(errors.New("not_directory"))
	}
	return uncertainOutcome(unix.Fsync(fd))
}
func (f *linuxFS) Available(n string) (uint64, error) {
	fd, _, e := f.open(n)
	if e != nil {
		return 0, e
	}
	defer unix.Close(fd)
	var s unix.Statfs_t
	if e = unix.Fstatfs(fd, &s); e != nil {
		return 0, e
	}
	if s.Bsize <= 0 || s.Bavail > (^uint64(0))/uint64(s.Bsize) {
		return 0, errors.New("space_unavailable")
	}
	return s.Bavail * uint64(s.Bsize), nil
}
func (f *linuxFS) Lock(file *os.File) (io.Closer, error) {
	if e := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		return nil, e
	}
	return &flockLease{fd: int(file.Fd())}, nil
}
func (f *linuxFS) Check() error {
	if os.Geteuid() != 0 {
		return errors.New("root_controller_required")
	}
	if _, e := localAccount(f, f.owner); e != nil {
		return e
	}
	for n, want := range f.anchors {
		got, e := f.Stat(n)
		if e != nil || !sameObject(got, want) {
			return errors.New("owned_resource_replaced")
		}
	}
	return nil
}

var _ fsAccess = (*linuxFS)(nil)

func (f *linuxFS) Anchor(n string, s ObjectIdentity) { f.anchors[n] = s }

func (f *linuxFS) Write(file *os.File, p []byte) (int, error) { return file.Write(p) }
