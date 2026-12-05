package cloudstorage

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

const googleContainerMarker = ".happy-google-journal-v1"

type googleContainerJournal struct {
	*googleFileJournal
	lock    *os.File
	binding string
}

func googleContainerBinding(root, marker os.FileInfo, seed, app, folder string) string {
	d, ok := root.Sys().(*syscall.Stat_t)
	f, fOK := marker.Sys().(*syscall.Stat_t)
	if !ok || !fOK || d.Dev != f.Dev || f.Nlink != 1 || !validLowerSHA256(seed) {
		return ""
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("happy-google-journal-v1\x00%d\x00%d\x00%d\x00%s\x00%s\x00%s", d.Dev, d.Ino, f.Ino, seed, app, folder)))
	return hex.EncodeToString(sum[:])
}

func openGoogleContainerJournal(dir, binding, app, folder string) (googleCreateJournal, error) {
	if !validLowerSHA256(binding) {
		return nil, errGoogleCreateReserved
	}
	f, e := openDropboxCreateFence(dir)
	if e != nil {
		return nil, errGoogleCreateReserved
	}
	j := &googleContainerJournal{googleFileJournal: &googleFileJournal{dir, f.root}, binding: binding}
	j.lock, e = f.root.Open(".")
	if e != nil {
		f.root.Close()
		return nil, errGoogleCreateReserved
	}
	if unix.Flock(int(j.lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil || !j.intact(app, folder) {
		j.close()
		return nil, errGoogleCreateReserved
	}
	return j, nil
}

func (j *googleContainerJournal) close() {
	j.lock.Close()
	j.root.Close()
}

func (j *googleContainerJournal) intact(app, folder string) bool {
	var space unix.Statfs_t
	if unix.Fstatfs(int(j.lock.Fd()), &space) != nil || space.Flags&unix.ST_RDONLY != 0 ||
		// Restrict the live fence to local ext4 (including ext2/ext3 family),
		// XFS or Btrfs; never rely on network/overlay filesystem locking.
		(space.Type != unix.EXT4_SUPER_MAGIC && space.Type != unix.XFS_SUPER_MAGIC && space.Type != unix.BTRFS_SUPER_MAGIC) {
		return false
	}
	root, e := j.lock.Stat()
	visible, v := os.Lstat(j.dir)
	if e != nil || v != nil || !os.SameFile(root, visible) || !privateDropboxFenceDir(visible) {
		return false
	}
	marker, e := j.root.Lstat(googleContainerMarker)
	if e != nil || !marker.Mode().IsRegular() || marker.Mode().Perm() != 0400 || marker.Size() != 64 {
		return false
	}
	f, e := j.root.OpenFile(googleContainerMarker, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if e != nil {
		return false
	}
	defer f.Close()
	current, e := f.Stat()
	if e != nil || !os.SameFile(marker, current) || current.Size() != 64 || current.Mode().Perm() != 0400 {
		return false
	}
	own, ok := current.Sys().(*syscall.Stat_t)
	if !ok || own.Uid != uint32(os.Geteuid()) {
		return false
	}
	raw, e := io.ReadAll(io.LimitReader(f, 65))
	return e == nil && googleContainerBinding(root, current, string(raw), app, folder) == j.binding
}

func (j *googleContainerJournal) reserveGoogle(app string, a googleCreateAttempt) error {
	if !j.intact(app, a.Parent) {
		return errGoogleCreateReserved
	}
	if e := j.googleFileJournal.reserveGoogle(app, a); e != nil {
		return e
	}
	if !j.intact(app, a.Parent) {
		return errGoogleCreateReserved
	}
	return nil
}
func (j *googleContainerJournal) findGoogle(app, folder, name string) (googleCreateAttempt, error) {
	if !j.intact(app, folder) {
		return googleCreateAttempt{}, errGoogleCreateReserved
	}
	return j.googleFileJournal.findGoogle(app, folder, name)
}
