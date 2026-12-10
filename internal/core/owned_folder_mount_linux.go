//go:build linux

package core

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
	fb "happy.local/happy/internal/filebrowser"
)

// Explicit storage must be a separate writable mount, not a directory that
// happens to exist on the application disk after the real mount disappears.
func checkMountedFolderRoot(stateDir, mediaRoot string) (os.FileInfo, error) {
	bad := func() (os.FileInfo, error) { return nil, fail("folders_media_mount_unavailable") }
	if !filepath.IsAbs(mediaRoot) || filepath.Clean(mediaRoot) != mediaRoot || mediaRoot == "/" || strings.ContainsAny(mediaRoot, "\\\x00\n\r\t") {
		return bad()
	}
	canonical, err := filepath.EvalSymlinks(mediaRoot)
	if err != nil || canonical != mediaRoot {
		return bad()
	}
	stateDir, err = filepath.EvalSymlinks(stateDir)
	if err != nil || localPathsOverlap(stateDir, mediaRoot) {
		return bad()
	}
	stateInfo, err := os.Stat(stateDir)
	before, e := os.Lstat(mediaRoot)
	if err != nil || e != nil || !privateFileDirectory(before) || os.SameFile(stateInfo, before) {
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
	defer dir.Close()
	actual, err := dir.Stat()
	if err != nil || !os.SameFile(before, actual) || !localDescriptorACL(dir) {
		return bad()
	}
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return bad()
	}
	defer f.Close()
	if !ownedFolderWritableMount(f, mediaRoot) {
		return bad()
	}
	named, err := os.Lstat(mediaRoot)
	if err != nil || !privateFileDirectory(named) || !os.SameFile(actual, named) {
		return bad()
	}
	return named, nil
}

func localPathsOverlap(a, b string) bool {
	contains := func(root, path string) bool {
		rel, err := filepath.Rel(root, path)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	return contains(a, b) || contains(b, a)
}

func ownedFolderWritableMount(r io.Reader, path string) bool {
	s := bufio.NewScanner(r)
	// Some container mountinfo lines include long overlay metadata.
	s.Buffer(make([]byte, 4096), 256<<10)
	encoded := strings.ReplaceAll(path, " ", `\040`)
	found := false
	for s.Scan() {
		line := strings.Fields(s.Text())
		if len(line) < 10 || line[4] != encoded {
			continue
		}
		if found {
			return false
		}
		hasRW := func(value string) bool {
			writable := false
			for _, opt := range strings.Split(value, ",") {
				if opt == "ro" {
					return false
				}
				writable = writable || opt == "rw"
			}
			return writable
		}
		gap := 6
		for gap < len(line) && line[gap] != "-" {
			gap++
		}
		if gap+3 != len(line)-1 || !hasRW(line[5]) || !hasRW(line[gap+3]) {
			return false
		}
		switch line[gap+1] {
		case "tmpfs", "ramfs", "devtmpfs", "proc", "sysfs":
			return false
		}
		found = true
	}
	return found && s.Err() == nil
}

// Pin both the explicitly enrolled root and its mount identity. SameFile
// alone cannot distinguish a detached/rebound mount of the same directory.
func ownedFolderNativeMediaPin(stateDir, mediaRoot string) (func(*os.File) error, error) {
	bad := func() error { return fail("folders_media_mount_unavailable") }
	open := func() (os.FileInfo, uint64, error) {
		expected, err := checkMountedFolderRoot(stateDir, mediaRoot)
		app, appErr := os.Stat(stateDir)
		if err != nil || appErr != nil || !ownedFolderSeparateDevices(app, expected) {
			return nil, 0, bad()
		}
		root, err := openLocalPrivateInputRoot(mediaRoot)
		if err != nil {
			return nil, 0, bad()
		}
		defer root.Close()
		dir, err := siteOpen(root, ".")
		if err != nil {
			return nil, 0, bad()
		}
		defer dir.Close()
		actual, err := dir.Stat()
		id, idErr := dlnaMountID(dir)
		if err != nil || idErr != nil || !os.SameFile(expected, actual) {
			return nil, 0, bad()
		}
		return actual, id, nil
	}
	identity, mount, err := open()
	if err != nil {
		return nil, err
	}
	return func(dir *os.File) error {
		current, currentMount, err := open()
		store, statErr := dir.Stat()
		storeMount, mountErr := dlnaMountID(dir)
		if err != nil || statErr != nil || mountErr != nil || currentMount != mount || storeMount != mount || !os.SameFile(identity, current) {
			return bad()
		}
		sdev, sok := privateFileDevice(store)
		rdev, rok := privateFileDevice(identity)
		if !sok || !rok || sdev != rdev {
			return bad()
		}
		return nil
	}, nil
}

// CheckMountedMediaRoom uses only this live, pinned store descriptor. The
// bound reserves two maximum index images plus an allocation block, so a
// large intake cannot knowingly consume the space needed for stage cleanup.
// This is preflight, not a reservation against other filesystem writers.
func (s *privateFileStorage) CheckMountedMediaRoom(size int64) error {
	if s.mountedMediaPin == nil || size <= fb.MaxFolderUploadBytes || size > fb.MaxMountedFolderMediaBytes {
		return fileError("files_storage_unavailable")
	}
	s.op.Lock()
	defer s.op.Unlock()
	if s.checkRoot() != nil {
		return fileError("files_storage_unavailable")
	}
	var raw unix.Statfs_t
	err := unix.Fstatfs(int(s.dir.Fd()), &raw)
	if s.checkRoot() != nil || err != nil {
		return fileError("files_storage_unavailable")
	}
	unit := raw.Frsize
	if unit == 0 {
		unit = raw.Bsize
	}
	if unit <= 0 {
		return fileError("files_storage_unavailable")
	}
	stat, err := storageCapacityFromBlocks(raw.Blocks, raw.Bfree, raw.Bavail, uint64(unit), raw.Flags&unix.ST_RDONLY != 0)
	if err != nil || stat.ReadOnly {
		return fileError("files_storage_unavailable")
	}
	reserve := uint64(size) + 2*fb.MaxIndexBytes
	// Subtract separately so a malformed unit cannot wrap headroom.
	if stat.Available < reserve || stat.Available-reserve < uint64(unit) {
		return fileError("files_capacity")
	}
	return nil
}

// A classic mount ID may be reused after unmount. Since the review does not
// hold a descriptor between requests, require the kernel's non-reused ID;
// older kernels fail closed for this reviewed entrypoint only.
func (s *privateFileStorage) mountedMediaReviewScope() (MountedFolderMediaReviewScope, error) {
	bad := func() (MountedFolderMediaReviewScope, error) {
		return MountedFolderMediaReviewScope{}, fileError("files_storage_unavailable")
	}
	if s.mountedMediaPin == nil || s.checkRoot() != nil {
		return bad()
	}
	var stat unix.Statx_t
	const mask = unix.STATX_MNT_ID_UNIQUE | unix.STATX_INO
	err := unix.Statx(int(s.dir.Fd()), "", unix.AT_EMPTY_PATH, mask, &stat)
	if s.checkRoot() != nil || err != nil || stat.Mask&mask != mask || stat.Mnt_id == 0 || stat.Ino == 0 {
		return bad()
	}
	return MountedFolderMediaReviewScope{MountID: stat.Mnt_id, Inode: stat.Ino, DeviceMajor: stat.Dev_major, DeviceMinor: stat.Dev_minor}, nil
}
