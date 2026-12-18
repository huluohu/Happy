//go:build linux

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type restoreDirectory struct {
	st    unix.Stat_t
	mount uint64
}

func restoreMountID(fd int) (uint64, error) {
	var st unix.Statx_t
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &st) != nil ||
		st.Mask&unix.STATX_MNT_ID == 0 || st.Mnt_id == 0 {
		return 0, errDockerMountedImportReceive
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd))
	if err != nil || len(raw) > 4096 {
		return 0, errDockerMountedImportReceive
	}
	matches := 0
	for _, line := range strings.Split(string(raw), "\n") {
		value, ok := strings.CutPrefix(line, "mnt_id:")
		if !ok {
			continue
		}
		parsed, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
		if err != nil || parsed != st.Mnt_id {
			return 0, errDockerMountedImportReceive
		}
		matches++
	}
	if matches != 1 {
		return 0, errDockerMountedImportReceive
	}
	return st.Mnt_id, nil
}

func restorePrivateDirectory(file *os.File, uid, gid uint32) (restoreDirectory, error) {
	fd := int(file.Fd())
	var snapshot restoreDirectory
	var fs unix.Statfs_t
	mount, err := restoreMountID(fd)
	if err != nil || unix.Fstat(fd, &snapshot.st) != nil ||
		snapshot.st.Mode != unix.S_IFDIR|0700 || snapshot.st.Uid != uid || snapshot.st.Gid != gid ||
		snapshot.st.Ino == 0 || unix.Fstatfs(fd, &fs) != nil || fs.Flags&unix.ST_RDONLY != 0 {
		return restoreDirectory{}, errDockerMountedImportReceive
	}
	snapshot.mount = mount
	return snapshot, nil
}

func (want restoreDirectory) matches(file *os.File, parent int, name string, uid, gid uint32) bool {
	have, err := restorePrivateDirectory(file, uid, gid)
	var named unix.Stat_t
	return err == nil && have.mount == want.mount && have.st.Dev == want.st.Dev &&
		have.st.Ino == want.st.Ino && unix.Fstatat(parent, name, &named, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		named.Dev == have.st.Dev && named.Ino == have.st.Ino && named.Mode == have.st.Mode &&
		named.Uid == have.st.Uid && named.Gid == have.st.Gid
}

func receiveDockerMountedImport(root, role, identity string, input io.Reader) error {
	if os.Getuid() != 10001 || os.Geteuid() != 10001 || os.Getgid() != 10001 || os.Getegid() != 10001 {
		return errDockerMountedImportReceive
	}
	return receiveDockerMountedImportAt(root, role, identity, input, 10001, 10001)
}

func receiveDockerMountedImportAt(root, role, identity string, input io.Reader, uid, gid uint32) error {
	leaves, err := readRestoreImportLeaves(input, role)
	if err != nil {
		return err
	}
	const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	// The fixed image path is still opened without symlinks at any component.
	fd, err := unix.Openat2(unix.AT_FDCWD, root, &unix.OpenHow{Flags: dirFlags,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return errDockerMountedImportReceive
	}
	base := os.NewFile(uintptr(fd), "approved-mounted-import-root")
	defer base.Close()
	snapshot, err := restorePrivateDirectory(base, uid, gid)
	if err != nil || fmt.Sprintf("%d:%d", snapshot.st.Dev, snapshot.st.Ino) != identity ||
		!snapshot.matches(base, unix.AT_FDCWD, root, uid, gid) {
		return errDockerMountedImportReceive
	}
	entries, err := base.Readdirnames(1)
	if err != io.EOF || len(entries) != 0 {
		return errDockerMountedImportReceive
	}
	target := base
	expected := snapshot
	if role == "storage" {
		target, expected, err = createRestoreMediaChild(base, snapshot, uid, gid)
		if err != nil {
			return err
		}
		defer target.Close()
	}
	stable := func() bool {
		if !snapshot.matches(base, unix.AT_FDCWD, root, uid, gid) {
			return false
		}
		return role == "application" || expected.matches(target, fd, "private-files-v1", uid, gid)
	}
	for _, leaf := range leaves {
		body := make([]byte, int(leaf.size))
		if _, err := io.ReadFull(input, body); err != nil {
			return errDockerMountedImportReceive
		}
		if err := writeRestoreImportLeaf(target, expected, leaf, body, uid, gid, stable); err != nil {
			clear(body)
			return err
		}
		clear(body)
	}
	var extra [1]byte
	if n, err := io.ReadFull(input, extra[:]); n != 0 || err != io.EOF || !stable() ||
		target.Sync() != nil || (target != base && base.Sync() != nil) || !stable() {
		return errDockerMountedImportReceive
	}
	return nil
}

func createRestoreMediaChild(base *os.File, parent restoreDirectory, uid, gid uint32) (*os.File, restoreDirectory, error) {
	bfd := int(base.Fd())
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, restoreDirectory{}, errDockerMountedImportReceive
	}
	staged := ".happy-v9-receive-" + hex.EncodeToString(nonce[:])
	if unix.Mkdirat(bfd, staged, 0700) != nil {
		return nil, restoreDirectory{}, errDockerMountedImportReceive
	}
	cfd, err := unix.Openat(bfd, staged, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, restoreDirectory{}, errDockerMountedImportReceive
	}
	child := os.NewFile(uintptr(cfd), "fresh-mounted-import-catalogue")
	snapshot, err := restorePrivateDirectory(child, uid, gid)
	if err != nil || snapshot.st.Dev != parent.st.Dev || snapshot.mount != parent.mount ||
		!snapshot.matches(child, bfd, staged, uid, gid) {
		child.Close()
		return nil, restoreDirectory{}, errDockerMountedImportReceive
	}
	entries, err := child.Readdirnames(1)
	if err != io.EOF || len(entries) != 0 ||
		unix.Renameat2(bfd, staged, bfd, "private-files-v1", unix.RENAME_NOREPLACE) != nil ||
		!snapshot.matches(child, bfd, "private-files-v1", uid, gid) {
		child.Close()
		return nil, restoreDirectory{}, errDockerMountedImportReceive
	}
	return child, snapshot, nil
}

func writeRestoreImportLeaf(target *os.File, dir restoreDirectory, leaf restoreImportLeaf, body []byte,
	uid, gid uint32, stable func() bool,
) error {
	digest := sha256.Sum256(body)
	if int64(len(body)) != leaf.size || hex.EncodeToString(digest[:]) != leaf.sha ||
		strings.ContainsAny(leaf.name, "/\\") || leaf.name == "" || leaf.name == "." || leaf.name == ".." || !stable() {
		return errDockerMountedImportReceive
	}
	td := int(target.Fd())
	fd, err := unix.Openat(td, leaf.name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return errDockerMountedImportReceive
	}
	file := os.NewFile(uintptr(fd), "exclusive-mounted-import-leaf")
	defer file.Close()
	var before, after, named unix.Stat_t
	mount, mErr := restoreMountID(fd)
	if mErr != nil || mount != dir.mount || unix.Fstat(fd, &before) != nil || before.Dev != dir.st.Dev ||
		before.Mode != unix.S_IFREG|0600 || before.Uid != uid || before.Gid != gid || before.Nlink != 1 || before.Size != 0 ||
		unix.Fstatat(td, leaf.name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || named != before || !stable() {
		return errDockerMountedImportReceive
	}
	n, err := file.Write(body)
	if err != nil || n != len(body) || file.Sync() != nil || unix.Fstat(fd, &after) != nil ||
		after.Ino != before.Ino || after.Dev != before.Dev || after.Mode != before.Mode || after.Uid != uid ||
		after.Gid != gid || after.Nlink != 1 || after.Size != leaf.size ||
		unix.Fstatat(td, leaf.name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || named != after || !stable() ||
		file.Close() != nil {
		return errDockerMountedImportReceive
	}
	return nil
}
