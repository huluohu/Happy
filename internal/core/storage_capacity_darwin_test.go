//go:build darwin && !ios

package core

import (
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
)

func TestStorageCapacityDarwinUsesExactHeldDirectory(t *testing.T) {
	parent := t.TempDir()
	directory := filepath.Join(parent, "fixed")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	source := openStorageCapacitySource(directory)
	t.Cleanup(func() { _ = source.Close() })
	darwin, ok := source.(*darwinStorageCapacitySource)
	if !ok {
		t.Fatal("owned directory was not pinned")
	}

	symlink := filepath.Join(parent, "alias")
	if err := os.Symlink(directory, symlink); err != nil {
		t.Fatal(err)
	}
	rejected := openStorageCapacitySource(symlink)
	t.Cleanup(func() { _ = rejected.Close() })
	if _, err := rejected.Read(); err != capacityObservationFailed {
		t.Fatal("final symlink became a capacity target")
	}

	pinnedFD := int(darwin.file.Fd())
	darwin.statfs = func(fd int, out *unix.Statfs_t) error {
		if fd != pinnedFD {
			t.Fatal("measurement did not use the held descriptor")
		}
		*out = unix.Statfs_t{Bsize: 4096, Iosize: 65536, Blocks: 10, Bfree: 6, Bavail: 4,
			Fstypename: [16]byte{'a', 'p', 'f', 's'}, Flags: unix.MNT_LOCAL | unix.MNT_RDONLY}
		return nil
	}
	if got, err := darwin.Read(); err != nil || got != (storageCapacitySample{40960, 24576, 16384, true}) {
		t.Fatalf("fundamental block size/readonly measurement=%+v reason=%v", got, err)
	}
	darwin.statfs = func(int, *unix.Statfs_t) error { return unix.EIO }
	if _, err := darwin.Read(); err != capacityObservationFailed {
		t.Fatal("raw syscall error was exposed")
	}

	darwin.statfs = func(fd int, out *unix.Statfs_t) error {
		if err := os.Rename(directory, filepath.Join(parent, "retired")); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(directory, 0700); err != nil {
			t.Fatal(err)
		}
		*out = unix.Statfs_t{Bsize: 4096, Blocks: 10, Bfree: 6, Bavail: 4,
			Fstypename: [16]byte{'a', 'p', 'f', 's'}, Flags: unix.MNT_LOCAL}
		return nil
	}
	if _, err := darwin.Read(); err != capacityObservationFailed {
		t.Fatal("replacement while reading was accepted")
	}
	darwin.statfs = func(int, *unix.Statfs_t) error {
		t.Fatal("replacement must be fenced before reading")
		return nil
	}
	if _, err := darwin.Read(); err != capacityObservationFailed {
		t.Fatal("later read adopted a replacement")
	}
}
