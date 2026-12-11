//go:build linux

// Package dockerstorageobserver supplies an unhooked, read-only Linux
// observation primitive. A caller still owns exact Engine and image selection;
// neither these bytes nor an unavailable observer authorize an upgrade.
package dockerstorageobserver

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

var errRefused = errors.New("docker_storage_observation_refused")

type scope struct {
	path, parent, leaf string
	limit              int64
}

type selected struct {
	role                      string
	epoch, device, inode, mnt uint64
}

// Observe accepts exactly:
// snapshot 1 {app|media} PID1_START_TICKS DEVICE INODE MOUNT_ID.
// Only the two fixed private mount roles and UID/GID 10001 are admitted. No
// path or command comes from the caller and this function never writes to disk.
func Observe(args []string, out io.Writer) error {
	if os.Geteuid() != 10001 || os.Getegid() != 10001 || out == nil {
		return errRefused
	}
	s, err := parse(args)
	if err != nil {
		return err
	}
	var fixed scope
	switch s.role {
	case "app":
		fixed = scope{"var/lib/happy", "", "file-folders-enrolled-v1.json", 4096}
	case "media":
		fixed = scope{"var/lib/happy-storage", "private-files-v1", "index.json", 2 << 20}
	default:
		return errRefused
	}
	return observe(s, fixed, "1/stat", 10001, 10001, out)
}

func parse(args []string) (selected, error) {
	if len(args) != 7 || args[0] != "snapshot" || args[1] != "1" ||
		(args[2] != "app" && args[2] != "media") {
		return selected{}, errRefused
	}
	var n [4]uint64
	for i, raw := range args[3:] {
		num, err := strconv.ParseUint(raw, 10, 64)
		if err != nil || strconv.FormatUint(num, 10) != raw {
			return selected{}, errRefused
		}
		n[i] = num
	}
	if n[0] == 0 || n[2] == 0 || n[3] == 0 {
		return selected{}, errRefused
	}
	return selected{args[2], n[0], n[1], n[2], n[3]}, nil
}

func confined(dir int, path string, flags int) (int, error) {
	return unix.Openat2(dir, path, &unix.OpenHow{
		Flags:   uint64(flags | unix.O_CLOEXEC),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
}

func trustedProc() (int, error) {
	fd, err := unix.Open("/proc", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, errRefused
	}
	var fs unix.Statfs_t
	if unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		unix.Close(fd)
		return -1, errRefused
	}
	return fd, nil
}

func processEpoch(proc int, name string) (uint64, error) {
	fd, err := confined(proc, name, unix.O_RDONLY|unix.O_NONBLOCK)
	if err != nil {
		return 0, errRefused
	}
	f := os.NewFile(uintptr(fd), "proc-stat")
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(raw) < 4 || len(raw) > 4096 {
		return 0, errRefused
	}
	closeComm := bytes.LastIndexByte(raw, ')')
	if closeComm < 1 || closeComm+2 >= len(raw) || raw[closeComm+1] != ' ' {
		return 0, errRefused
	}
	fields := bytes.Fields(raw[closeComm+2:])
	if len(fields) < 20 {
		return 0, errRefused
	}
	epoch, err := strconv.ParseUint(string(fields[19]), 10, 64)
	if err != nil || epoch == 0 {
		return 0, errRefused
	}
	return epoch, nil
}

func mountID(fd int) (uint64, error) {
	var st unix.Statx_t
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &st) != nil ||
		st.Mask&unix.STATX_MNT_ID == 0 || st.Mnt_id == 0 {
		return 0, errRefused
	}
	return st.Mnt_id, nil
}

type fingerprint struct {
	dev, ino, mnt, nlink uint64
	uid, gid, mode       uint32
	size                 int64
	mtime, ctime         unix.Timespec
}

func identity(fd int) (fingerprint, error) {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return fingerprint{}, errRefused
	}
	mount, err := mountID(fd)
	if err != nil {
		return fingerprint{}, errRefused
	}
	return fingerprint{uint64(st.Dev), uint64(st.Ino), mount, uint64(st.Nlink), st.Uid, st.Gid,
		uint32(st.Mode), int64(st.Size), st.Mtim, st.Ctim}, nil
}

func readSafe(proc, pinned int, expected fingerprint, limit int64) ([]byte, error) {
	// Only the observer's internally issued descriptor may be reopened. This
	// follows the specific trusted procfs magic link, never the archive path.
	fd, err := unix.Openat(proc, "self/fd/"+strconv.Itoa(pinned),
		unix.O_RDONLY|unix.O_NOATIME|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errRefused
	}
	f := os.NewFile(uintptr(fd), "pinned-live-observation")
	defer f.Close()
	first, err := identity(fd)
	if err != nil || first != expected {
		return nil, errRefused
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	last, lastErr := identity(fd)
	if err != nil || lastErr != nil || int64(len(raw)) != expected.size || last != expected {
		clear(raw)
		return nil, errRefused
	}
	return raw, nil
}

func observe(s selected, sc scope, procName string, uid, gid uint32, out io.Writer) error {
	proc, err := trustedProc()
	if err != nil {
		return errRefused
	}
	defer unix.Close(proc)
	epoch, err := processEpoch(proc, procName)
	if err != nil || epoch != s.epoch {
		return errRefused
	}
	root, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return errRefused
	}
	defer unix.Close(root)

	mount, parent, leaf := -1, -1, -1
	// Each call follows a single fixed descriptor chain; no aliases are used.
	selectFiles := func() (origin, enclosing, file fingerprint, err error) {
		closeSelected := func() {
			for _, fd := range []int{leaf, parent, mount} {
				if fd >= 0 {
					unix.Close(fd)
				}
			}
			mount, parent, leaf = -1, -1, -1
		}
		closeSelected()
		mount, err = confined(root, sc.path, unix.O_PATH|unix.O_DIRECTORY)
		if err != nil {
			return origin, enclosing, file, errRefused
		}
		origin, err = identity(mount)
		if err != nil || origin.dev != s.device || origin.ino != s.inode || origin.mnt != s.mnt ||
			origin.uid != uid || origin.gid != gid || origin.mode != unix.S_IFDIR|0700 {
			return origin, enclosing, file, errRefused
		}
		dir := mount
		enclosing = origin
		if sc.parent != "" {
			parent, err = confined(mount, sc.parent, unix.O_PATH|unix.O_DIRECTORY)
			if err != nil {
				return origin, enclosing, file, errRefused
			}
			dir = parent
			enclosing, err = identity(dir)
			if err != nil || enclosing.dev != s.device || enclosing.mnt != s.mnt ||
				enclosing.uid != uid || enclosing.gid != gid || enclosing.mode != unix.S_IFDIR|0700 {
				return origin, enclosing, file, errRefused
			}
		}
		leaf, err = confined(dir, sc.leaf, unix.O_PATH)
		if err != nil {
			return origin, enclosing, file, errRefused
		}
		file, err = identity(leaf)
		if err != nil || file.dev != s.device || file.mnt != s.mnt || file.uid != uid ||
			file.gid != gid || file.mode != unix.S_IFREG|0600 || file.nlink != 1 ||
			file.size < 1 || file.size > sc.limit {
			return origin, enclosing, file, errRefused
		}
		return origin, enclosing, file, nil
	}
	defer func() {
		for _, fd := range []int{leaf, parent, mount} {
			if fd >= 0 {
				unix.Close(fd)
			}
		}
	}()
	_, enclosing, file, err := selectFiles()
	if err != nil {
		return errRefused
	}
	raw, err := readSafe(proc, leaf, file, sc.limit)
	if err != nil {
		return errRefused
	}
	defer clear(raw)
	_, currentParent, currentFile, err := selectFiles()
	if err != nil || currentFile != file || (sc.parent != "" && currentParent != enclosing) {
		return errRefused
	}
	epoch, err = processEpoch(proc, procName)
	if err != nil || epoch != s.epoch {
		return errRefused
	}

	// Form the complete bounded frame before touching stdout; refuse on a short
	// write. The consumer still verifies exact EOF and the selected receipt.
	head := fmt.Sprintf("happy-live-storage-v1 %s %d %d %d %d %d %d %d %d %d %d %d\n",
		s.role, s.epoch, s.device, s.inode, s.mnt, enclosing.ino, file.ino,
		file.mtime.Sec, file.mtime.Nsec, file.ctime.Sec, file.ctime.Nsec, file.size)
	output := append([]byte(head), raw...)
	defer clear(output)
	n, err := out.Write(output)
	if err != nil || n != len(output) {
		return errRefused
	}
	return nil
}
