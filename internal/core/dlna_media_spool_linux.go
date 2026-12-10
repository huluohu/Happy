//go:build linux

package core

import (
	"bufio"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Anonymous output and the catalog remain on the same verified mount; output
// creation never follows a path that could be rebound after validation.
type linuxDLNAMountedSpool struct {
	folder    *enrolledFolderAccess
	dir       *os.File
	pinned    dlnaSpoolIdentity
	appDevice uint64
}

func openDLNAMountedSpool(folder *enrolledFolderAccess) (dlnaMountedSpool, error) {
	if folder.binding.MediaRoot == "" {
		return nil, nil
	}
	dir, pin, err := dlnaOpenVerifiedMedia(folder)
	if err != nil {
		return nil, err
	}
	s := &linuxDLNAMountedSpool{folder: folder, dir: dir, pinned: pin, appDevice: pin.device}
	// If the app directory cannot be independently identified, retain the
	// stricter existing app estimate. The two pathname checks are separate.
	if app, err := os.Stat(filepath.Dir(folder.gateway.path)); err == nil {
		if v, ok := privateFileDevice(app); ok {
			s.appDevice = v
		}
	}
	return s, nil
}

func dlnaOpenVerifiedMedia(folder *enrolledFolderAccess) (*os.File, dlnaSpoolIdentity, error) {
	bad := func() (*os.File, dlnaSpoolIdentity, error) {
		return nil, dlnaSpoolIdentity{}, fail("dlna_media_space_unavailable")
	}
	if err := folder.Check(); err != nil {
		return nil, dlnaSpoolIdentity{}, err
	}
	mediaRoot := folder.binding.MediaRoot
	expected, err := checkMountedFolderRoot(filepath.Dir(folder.registration), mediaRoot)
	if err != nil || folder.storage == nil || folder.storage.checkRoot() != nil {
		return bad()
	}
	root, err := openLocalPrivateInputRoot(mediaRoot)
	if err != nil {
		return bad()
	}
	defer root.Close()
	dir, err := siteOpen(root, ".")
	if err != nil {
		return bad()
	}
	ready := false
	defer func() {
		if !ready {
			_ = dir.Close()
		}
	}()
	actual, err := dir.Stat()
	if err != nil || !os.SameFile(expected, actual) || !privateFileDirectory(actual) || !localDescriptorACL(dir) {
		return bad()
	}
	var st, store unix.Stat_t
	if unix.Fstat(int(dir.Fd()), &st) != nil || unix.Fstat(int(folder.storage.dir.Fd()), &store) != nil || st.Dev != store.Dev {
		return bad()
	}
	mount, err := dlnaMountID(dir)
	same, storeErr := dlnaMountID(folder.storage.dir)
	named, ne := os.Lstat(mediaRoot)
	if err != nil || storeErr != nil || mount != same || ne != nil || !os.SameFile(actual, named) {
		return bad()
	}
	ready = true
	return dir, dlnaSpoolIdentity{device: uint64(st.Dev), inode: uint64(st.Ino), mount: mount}, nil
}

func dlnaMountID(f *os.File) (uint64, error) {
	fd := int(f.Fd())
	var out unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &out); err == nil && out.Mask&unix.STATX_MNT_ID != 0 && out.Mnt_id != 0 {
		return out.Mnt_id, nil
	}
	// fdinfo exposes kernel mount IDs on older Linux before STATX_MNT_ID.
	// The numeric name belongs to our still-live descriptor.
	info, err := os.Open("/proc/self/fdinfo/" + strconv.Itoa(fd))
	if err != nil {
		return 0, err
	}
	defer info.Close()
	scanner := bufio.NewScanner(io.LimitReader(info, 4096))
	var found uint64
	for scanner.Scan() {
		line, ok := strings.CutPrefix(scanner.Text(), "mnt_id:")
		if !ok {
			continue
		}
		v, err := strconv.ParseUint(strings.TrimSpace(line), 10, 64)
		if err != nil || v == 0 || found != 0 {
			return 0, fail("dlna_media_space_unavailable")
		}
		found = v
	}
	if found == 0 || scanner.Err() != nil {
		return 0, fail("dlna_media_space_unavailable")
	}
	return found, nil
}

func (s *linuxDLNAMountedSpool) identity() dlnaSpoolIdentity { return s.pinned }
func (s *linuxDLNAMountedSpool) sharesAppDevice() bool       { return s.appDevice == s.pinned.device }
func (s *linuxDLNAMountedSpool) close()                      { _ = s.dir.Close() }
func (s *linuxDLNAMountedSpool) check() error {
	current, pin, err := dlnaOpenVerifiedMedia(s.folder)
	if err != nil {
		return err
	}
	_ = current.Close()
	if pin != s.pinned {
		return fail("dlna_media_space_unavailable")
	}
	return nil
}

func (s *linuxDLNAMountedSpool) requireRoom(bytes uint64) error {
	if err := s.check(); err != nil {
		return err
	}
	var st unix.Statfs_t
	if unix.Fstatfs(int(s.dir.Fd()), &st) != nil {
		return fail("dlna_media_space_unavailable")
	}
	unit := st.Frsize
	if unit == 0 {
		unit = st.Bsize
	}
	if unit <= 0 {
		return fail("dlna_media_space_unavailable")
	}
	cap, err := storageCapacityFromBlocks(st.Blocks, st.Bfree, st.Bavail, uint64(unit), st.Flags&unix.ST_RDONLY != 0)
	if err != nil || cap.ReadOnly {
		return fail("dlna_media_space_unavailable")
	}
	if cap.Available < bytes {
		return fail("dlna_media_space_low")
	}
	return nil
}

func (s *linuxDLNAMountedSpool) openAnonymous() (*os.File, error) {
	if err := s.check(); err != nil {
		return nil, err
	}
	f, err := dlnaAnonymousAt(int(s.dir.Fd()), unix.Openat, unix.Unlinkat, unix.Fsync)
	if err != nil {
		if errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT) || errors.Is(err, unix.EROFS) {
			return nil, err
		}
		return nil, fail("dlna_media_space_unavailable")
	}
	if err = s.check(); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func dlnaAnonymousAt(dir int, openat func(int, string, int, uint32) (int, error), unlinkat func(int, string, int) error, syncDir func(int) error) (*os.File, error) {
	flags := unix.O_RDWR | unix.O_EXCL | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := openat(dir, ".", flags|unix.O_TMPFILE, 0600)
	const unavailable = "dlna_media_space_unavailable"
	if err == nil {
		if !dlnaPrivateAnonymousFD(fd) {
			_ = unix.Close(fd)
			return nil, fail(unavailable)
		}
		return os.NewFile(uintptr(fd), "anonymous DLNA media"), nil
	}
	if !errors.Is(err, unix.EOPNOTSUPP) && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.EISDIR) && !errors.Is(err, unix.ENOSYS) {
		return nil, err
	}
	// Compatibility: exclusively create an empty 0600 marker directly under
	// the same pinned private mount, never in the catalog. Unlink that exact
	// inode and sync the directory before granting write access: a crash
	// must not restore a temporary name pointing to later media bytes.
	name := ".happy-dlna-" + NewID()
	fd, err = openat(dir, name, flags|unix.O_CREAT, 0600)
	if err != nil {
		return nil, err
	}
	var held, named unix.Stat_t
	if unix.Fstat(fd, &held) != nil || unix.Fstatat(dir, name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		!dlnaPrivateSpoolStat(held) || held.Nlink != 1 || held.Dev != named.Dev || held.Ino != named.Ino ||
		unlinkat(dir, name, 0) != nil || syncDir(dir) != nil || !dlnaPrivateAnonymousFD(fd) {
		_ = unix.Close(fd)
		return nil, fail(unavailable)
	}
	return os.NewFile(uintptr(fd), "anonymous DLNA media"), nil
}

func dlnaPrivateAnonymousFD(fd int) bool {
	var st unix.Stat_t
	return unix.Fstat(fd, &st) == nil && dlnaPrivateSpoolStat(st) && st.Nlink == 0
}

func dlnaPrivateSpoolStat(st unix.Stat_t) bool {
	return st.Mode == unix.S_IFREG|0600 && st.Uid == uint32(os.Geteuid()) && st.Size == 0
}
