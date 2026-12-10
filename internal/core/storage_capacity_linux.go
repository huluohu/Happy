//go:build linux

package core

import (
	"golang.org/x/sys/unix"
	"os"
)

type linuxStorageCapacitySource struct {
	directory string
	file      *os.File
	statfs    func(int, *unix.Statfs_t) error
}

func openStorageCapacitySource(absoluteDirectory string) storageCapacitySource {
	// Only the final component is refused as a symlink. Intermediate aliases are
	// trusted operator configuration, not an ancestry-custody or sandbox proof.
	fd, err := unix.Open(absoluteDirectory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return failedStorageCapacitySource{capacityObservationFailed}
	}
	s := &linuxStorageCapacitySource{directory: absoluteDirectory, file: os.NewFile(uintptr(fd), "management_data"), statfs: unix.Fstatfs}
	if !s.namedDirectoryMatches() {
		_ = s.Close()
		return failedStorageCapacitySource{capacityObservationFailed}
	}
	return s
}

func (s *linuxStorageCapacitySource) namedDirectoryMatches() bool {
	named, err := os.Lstat(s.directory)
	if err != nil || !named.IsDir() {
		return false
	}
	pinned, err := s.file.Stat()
	return err == nil && pinned.IsDir() && os.SameFile(named, pinned)
}

func (s *linuxStorageCapacitySource) Read() (storageCapacitySample, error) {
	return s.readCapacity(true)
}

// The public diagnostic recognizes specific filesystem types. For this local
// spool guard, validated native block counts can still protect other filesystem
// types that supported anonymous media files before the guard existed.
func (s *linuxStorageCapacitySource) readDLNASpoolCapacity() (storageCapacitySample, error) {
	return s.readCapacity(false)
}

func (s *linuxStorageCapacitySource) readCapacity(allowlisted bool) (storageCapacitySample, error) {
	if !s.namedDirectoryMatches() {
		return storageCapacitySample{}, capacityObservationFailed
	}
	var stat unix.Statfs_t
	err := s.statfs(int(s.file.Fd()), &stat)
	// Recheck even after a failed syscall, and never reopen a replacement target.
	if !s.namedDirectoryMatches() || err != nil {
		return storageCapacitySample{}, capacityObservationFailed
	}
	switch stat.Type {
	case unix.EXT4_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.TMPFS_MAGIC, unix.OVERLAYFS_SUPER_MAGIC:
	default:
		if allowlisted {
			return storageCapacitySample{}, capacityFilesystemUnsupported
		}
	}
	// Linux Frsize is the fundamental allocation unit. Bsize is used only when
	// the kernel explicitly reports Frsize=0, never for a negative observation.
	unit := stat.Frsize
	if unit == 0 {
		unit = stat.Bsize
	}
	if unit <= 0 {
		return storageCapacitySample{}, capacityInvalidObservation
	}
	return storageCapacityFromBlocks(stat.Blocks, stat.Bfree, stat.Bavail, uint64(unit), stat.Flags&unix.ST_RDONLY != 0)
}
func (s *linuxStorageCapacitySource) Close() error { return s.file.Close() }
