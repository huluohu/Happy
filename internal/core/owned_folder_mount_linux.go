//go:build linux

package core

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strconv"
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
	app, err := os.Open(stateDir)
	if err != nil {
		return bad()
	}
	defer app.Close()
	appActual, err := app.Stat()
	if err != nil || !appActual.IsDir() || !os.SameFile(stateInfo, appActual) {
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
	var identity ownedFolderMountIdentity
	mode := observeOwnedFolderMount(f, stateDir, mediaRoot, &identity)
	if mode == ownedFolderMountUnavailable || identity.app == identity.media ||
		!ownedFolderMountDescriptorMatches(app, identity.app, ownedFolderMountUnavailable) ||
		!ownedFolderMountDescriptorMatches(dir, identity.media, mode) {
		return bad()
	}
	named, err := os.Lstat(mediaRoot)
	appNamed, appErr := os.Lstat(stateDir)
	if err != nil || appErr != nil || !privateFileDirectory(named) || !os.SameFile(actual, named) ||
		!os.SameFile(appActual, appNamed) {
		return bad()
	}
	if mode == ownedFolderMountReadOnly {
		return named, errOwnedFolderReadOnly
	}
	return named, nil
}

type ownedFolderMountIdentity struct {
	app, media uint64
}

// The descriptor must be the mount we evaluated, not an earlier or later
// binding of the same inode. For the target, mount read-only observations
// must agree in both directions before reporting either writable or read-only.
func ownedFolderMountDescriptorMatches(dir *os.File, expected uint64, mode ownedFolderMountMode) bool {
	actual, err := dlnaMountID(dir)
	if err != nil || expected == 0 || actual != expected {
		return false
	}
	if mode == ownedFolderMountUnavailable { // no access mode constraint on app side
		return true
	}
	var fs unix.Statfs_t
	return unix.Fstatfs(int(dir.Fd()), &fs) == nil &&
		(fs.Flags&unix.ST_RDONLY != 0) == (mode == ownedFolderMountReadOnly)
}

func localPathsOverlap(a, b string) bool {
	contains := func(root, path string) bool {
		rel, err := filepath.Rel(root, path)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	return contains(a, b) || contains(b, a)
}

// mountinfo escapes only these four bytes. Decode once so a literal escaped
// backslash cannot turn into a second path separator or control character.
func ownedFolderMountPath(value string) (string, bool) {
	var path strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] != '\\' {
			path.WriteByte(value[i])
			continue
		}
		if i+3 >= len(value) {
			return "", false
		}
		switch value[i+1 : i+4] {
		case "040":
			path.WriteByte(' ')
		case "011":
			path.WriteByte('\t')
		case "012":
			path.WriteByte('\n')
		case "134":
			path.WriteByte('\\')
		default:
			return "", false
		}
		i += 3
	}
	decoded := path.String()
	return decoded, filepath.IsAbs(decoded) && filepath.Clean(decoded) == decoded
}

func ownedFolderMountContains(parent, path string) bool {
	return parent == "/" || parent == path || strings.HasPrefix(path, parent+"/")
}

func ownedFolderMountDevice(value string) ([2]uint64, bool) {
	a, b, ok := strings.Cut(value, ":")
	major, ea := strconv.ParseUint(a, 10, 32)
	minor, eb := strconv.ParseUint(b, 10, 32)
	return [2]uint64{major, minor}, ok && ea == nil && eb == nil
}

type ownedFolderMountMode uint8

const (
	ownedFolderMountUnavailable ownedFolderMountMode = iota
	ownedFolderMountWritable
	ownedFolderMountReadOnly
)

func ownedFolderMountOptions(value string) ownedFolderMountMode {
	var rw, ro bool
	for _, opt := range strings.Split(value, ",") {
		rw = rw || opt == "rw"
		ro = ro || opt == "ro"
	}
	switch {
	case rw && !ro:
		return ownedFolderMountWritable
	case ro && !rw:
		return ownedFolderMountReadOnly
	default:
		return ownedFolderMountUnavailable
	}
}

// Compare both paths in one namespace snapshot. A bind target can look
// independent in the namespace while mapping to the same underlying subtree.
// This is an admission check, not a lease on either mount across later I/O.
func ownedFolderWritableMount(r io.Reader, state, path string) bool {
	return inspectOwnedFolderMount(r, state, path) == ownedFolderMountWritable
}

func inspectOwnedFolderMount(r io.Reader, state, path string) ownedFolderMountMode {
	return observeOwnedFolderMount(r, state, path, &ownedFolderMountIdentity{})
}

func observeOwnedFolderMount(r io.Reader, state, path string, identity *ownedFolderMountIdentity) ownedFolderMountMode {
	if !filepath.IsAbs(state) || filepath.Clean(state) != state ||
		!filepath.IsAbs(path) || filepath.Clean(path) != path || localPathsOverlap(state, path) {
		return ownedFolderMountUnavailable
	}
	s := bufio.NewScanner(r)
	// Some container mountinfo lines include long overlay metadata.
	s.Buffer(make([]byte, 4096), 256<<10)
	var appAt, appRoot, fileRoot string
	var appDev, fileDev [2]uint64
	var mode ownedFolderMountMode
	seen := make(map[string]bool)
	for s.Scan() {
		// mountinfo uses literal ASCII spaces as delimiters and octal
		// escapes ASCII whitespace in paths. Unicode whitespace is a valid
		// path byte sequence, not a delimiter (notably U+00A0).
		line := strings.Split(s.Text(), " ")
		if len(line) < 10 {
			return ownedFolderMountUnavailable
		}
		for _, field := range line {
			if field == "" {
				return ownedFolderMountUnavailable
			}
		}
		at, ok := ownedFolderMountPath(line[4])
		if !ok {
			return ownedFolderMountUnavailable
		}
		appAncestor := ownedFolderMountContains(at, state)
		fileAncestor := ownedFolderMountContains(at, path)
		if (at != state && ownedFolderMountContains(state, at)) ||
			(at != path && ownedFolderMountContains(path, at)) {
			// A mount beneath either tree can map it back into the other.
			// The selected roots alone cannot certify a subtree with nested mounts.
			return ownedFolderMountUnavailable
		}
		if !appAncestor && !fileAncestor {
			continue
		}
		if seen[at] {
			return ownedFolderMountUnavailable // stacked mount: pathname alone cannot identify the visible row
		}
		seen[at] = true
		root, rootOK := ownedFolderMountPath(line[3])
		device, devOK := ownedFolderMountDevice(line[2])
		mountID, idErr := strconv.ParseUint(line[0], 10, 64)
		gap := 6
		for gap < len(line) && line[gap] != "-" {
			gap++
		}
		if !rootOK || !devOK || idErr != nil || mountID == 0 || gap+3 != len(line)-1 {
			return ownedFolderMountUnavailable
		}
		if appAncestor && len(at) > len(appAt) {
			appAt, appRoot, appDev = at, root, device
			identity.app = mountID
		}
		if at == path {
			mountMode, fsMode := ownedFolderMountOptions(line[5]), ownedFolderMountOptions(line[gap+3])
			if mountMode == ownedFolderMountUnavailable || fsMode == ownedFolderMountUnavailable {
				return ownedFolderMountUnavailable
			}
			mode = ownedFolderMountWritable
			if mountMode == ownedFolderMountReadOnly || fsMode == ownedFolderMountReadOnly {
				mode = ownedFolderMountReadOnly
			}
			switch line[gap+1] {
			case "tmpfs", "ramfs", "devtmpfs", "proc", "sysfs":
				return ownedFolderMountUnavailable
			}
			fileRoot, fileDev = root, device
			identity.media = mountID
		}
	}
	if s.Err() != nil || appAt == "" || fileRoot == "" {
		return ownedFolderMountUnavailable
	}
	relative, err := filepath.Rel(appAt, state)
	if err != nil {
		return ownedFolderMountUnavailable
	}
	appPhysical := filepath.Join(appRoot, relative)
	if appDev == fileDev && localPathsOverlap(appPhysical, fileRoot) {
		return ownedFolderMountUnavailable
	}
	return mode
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

// Upgrade-only legacy mounts use the same unique ID as mounted-profile media.
// Check it on both existing trusted descriptors; never fall back to SameFile
// or classic, reusable mount IDs as cross-run evidence.
func (s *privateFileStorage) upgradeMediaReviewScope(stateDir, mediaRoot string) (MountedFolderMediaReviewScope, error) {
	bad := func() (MountedFolderMediaReviewScope, error) {
		return MountedFolderMediaReviewScope{}, fileError("files_storage_unavailable")
	}
	expected, e := checkMountedFolderRoot(stateDir, mediaRoot)
	if e != nil || s.checkRoot() != nil {
		return bad()
	}
	root, e := openLocalPrivateInputRoot(mediaRoot)
	if e != nil {
		return bad()
	}
	defer root.Close()
	d, e := siteOpen(root, ".")
	if e != nil {
		return bad()
	}
	defer d.Close()
	actual, e := d.Stat()
	if e != nil || !os.SameFile(expected, actual) || !localDescriptorACL(d) {
		return bad()
	}
	const mask = unix.STATX_MNT_ID_UNIQUE | unix.STATX_INO
	var media, store unix.Statx_t
	if unix.Statx(int(d.Fd()), "", unix.AT_EMPTY_PATH, mask, &media) != nil ||
		unix.Statx(int(s.dir.Fd()), "", unix.AT_EMPTY_PATH, mask, &store) != nil ||
		media.Mask&mask != mask || store.Mask&mask != mask || media.Mnt_id == 0 ||
		store.Mnt_id != media.Mnt_id || store.Ino == 0 ||
		media.Dev_major != store.Dev_major || media.Dev_minor != store.Dev_minor || s.checkRoot() != nil {
		return bad()
	}
	return MountedFolderMediaReviewScope{MountID: store.Mnt_id, Inode: store.Ino, DeviceMajor: store.Dev_major, DeviceMinor: store.Dev_minor}, nil
}
