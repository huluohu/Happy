//go:build darwin && !ios

package core

import (
	"os"

	"golang.org/x/sys/unix"
)

type darwinStorageCapacitySource struct {
	directory string
	file      *os.File
	statfs    func(int, *unix.Statfs_t) error
}

func openStorageCapacitySource(absoluteDirectory string) storageCapacitySource {
	// Same fixed operator-configured directory as Linux. Reject a final symlink;
	// trusted intermediate aliases are not an ancestry-custody proof.
	fd, err := unix.Open(absoluteDirectory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return failedStorageCapacitySource{capacityObservationFailed}
	}
	source := &darwinStorageCapacitySource{directory: absoluteDirectory, file: os.NewFile(uintptr(fd), "management_data"), statfs: unix.Fstatfs}
	if !source.namedDirectoryMatches() {
		_ = source.Close()
		return failedStorageCapacitySource{capacityObservationFailed}
	}
	return source
}

func (s *darwinStorageCapacitySource) namedDirectoryMatches() bool {
	named, err := os.Lstat(s.directory)
	if err != nil || !named.IsDir() {
		return false
	}
	pinned, err := s.file.Stat()
	return err == nil && pinned.IsDir() && os.SameFile(named, pinned)
}

func (s *darwinStorageCapacitySource) Read() (storageCapacitySample, error) {
	return s.readCapacity(true)
}

func (s *darwinStorageCapacitySource) readDLNASpoolCapacity() (storageCapacitySample, error) {
	return s.readCapacity(false)
}

func (s *darwinStorageCapacitySource) readCapacity(apfsOnly bool) (storageCapacitySample, error) {
	if !s.namedDirectoryMatches() {
		return storageCapacitySample{}, capacityObservationFailed
	}
	var stat unix.Statfs_t
	err := s.statfs(int(s.file.Fd()), &stat)
	if !s.namedDirectoryMatches() || err != nil {
		return storageCapacitySample{}, capacityObservationFailed
	}
	// Darwin Bsize is the fundamental allocation unit. Iosize is a preferred
	// transfer size; it never participates in capacity calculation.
	readOnly := stat.Flags&unix.MNT_RDONLY != 0
	if apfsOnly {
		return storageCapacityAPFS(stat.Fstypename, stat.Flags&unix.MNT_LOCAL != 0, readOnly,
			stat.Blocks, stat.Bfree, stat.Bavail, stat.Bsize)
	}
	return storageCapacityFromBlocks(stat.Blocks, stat.Bfree, stat.Bavail, uint64(stat.Bsize), readOnly)
}

func (s *darwinStorageCapacitySource) Close() error { return s.file.Close() }
