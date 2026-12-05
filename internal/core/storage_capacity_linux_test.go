//go:build linux

package core

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
)

func TestStorageCapacityLinuxPinnedDirectory(t *testing.T) {
	for _, replacement := range []string{"directory", "symlink"} {
		t.Run(replacement, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "data")
			if e := os.Mkdir(path, 0700); e != nil {
				t.Fatal(e)
			}
			source := openStorageCapacitySource(path)
			defer source.Close()
			entries, e := os.ReadDir(path)
			if e != nil || len(entries) != 0 {
				t.Fatal(entries, e)
			}
			sample, e := source.Read()
			if e != nil {
				t.Fatal(e)
			}
			if sample.Total == 0 || sample.Available > sample.Free || sample.Free > sample.Total {
				t.Fatal(sample)
			}
			if e := os.Rename(path, path+"-old"); e != nil {
				t.Fatal(e)
			}
			if replacement == "directory" {
				e = os.Mkdir(path, 0700)
			} else {
				e = os.Symlink(path+"-old", path)
			}
			if e != nil {
				t.Fatal(e)
			}
			if _, e := source.Read(); e != capacityObservationFailed {
				t.Fatalf("replacement accepted: %v", e)
			}
		})
	}
	t.Run("final-symlink-acquisition", func(t *testing.T) {
		root := t.TempDir()
		path := filepath.Join(root, "alias")
		if e := os.Symlink(root, path); e != nil {
			t.Fatal(e)
		}
		source := openStorageCapacitySource(path)
		defer source.Close()
		if _, e := source.Read(); e != capacityObservationFailed {
			t.Fatal(e)
		}
	})
	t.Run("missing", func(t *testing.T) {
		source := openStorageCapacitySource(filepath.Join(t.TempDir(), "missing"))
		defer source.Close()
		if _, e := source.Read(); e != capacityObservationFailed {
			t.Fatal(e)
		}
	})
	t.Run("intermediate-configured-alias", func(t *testing.T) {
		root := t.TempDir()
		real := filepath.Join(root, "real")
		_ = os.Mkdir(real, 0700)
		_ = os.Mkdir(filepath.Join(real, "data"), 0700)
		_ = os.Symlink(real, filepath.Join(root, "alias"))
		source := openStorageCapacitySource(filepath.Join(root, "alias", "data"))
		defer source.Close()
		if _, e := source.Read(); e != nil {
			t.Fatal(e)
		}
	})
}

func TestStorageCapacityLinuxProbe(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stat   unix.Statfs_t
		err    error
		reason error
	}{
		{"ext4", unix.Statfs_t{Type: unix.EXT4_SUPER_MAGIC, Blocks: 10, Bfree: 6, Bavail: 4, Frsize: 4096, Bsize: 2048, Flags: unix.ST_RDONLY}, nil, nil},
		{"fallback", unix.Statfs_t{Type: unix.TMPFS_MAGIC, Blocks: 10, Bfree: 6, Bavail: 4, Bsize: 4096}, nil, nil},
		{"unknown", unix.Statfs_t{Type: 0x1234}, nil, capacityFilesystemUnsupported},
		{"error", unix.Statfs_t{}, unix.EIO, capacityObservationFailed},
		{"bad-unit", unix.Statfs_t{Type: unix.XFS_SUPER_MAGIC, Blocks: 1, Frsize: -1, Bsize: 4096}, nil, capacityInvalidObservation},
		{"bad-counts", unix.Statfs_t{Type: unix.BTRFS_SUPER_MAGIC, Blocks: 1, Bfree: 2, Frsize: 4096}, nil, capacityInvalidObservation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := openStorageCapacitySource(t.TempDir())
			defer source.Close()
			native, ok := source.(*linuxStorageCapacitySource)
			if !ok {
				t.Fatalf("%T", source)
			}
			native.statfs = func(_ int, out *unix.Statfs_t) error { *out = tc.stat; return tc.err }
			got, e := source.Read()
			if e != tc.reason {
				t.Fatalf("got=%+v err=%v want=%v", got, e, tc.reason)
			}
			if e == nil && (got.Total != 40960 || got.Free != 24576 || got.Available != 16384 || got.ReadOnly != (tc.stat.Flags&unix.ST_RDONLY != 0)) {
				t.Fatal(got)
			}
		})
	}
	t.Run("replacement-during-probe", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "data")
		_ = os.Mkdir(path, 0700)
		s := openStorageCapacitySource(path)
		defer s.Close()
		native := s.(*linuxStorageCapacitySource)
		native.statfs = func(fd int, out *unix.Statfs_t) error {
			if e := os.Rename(path, path+"-old"); e != nil {
				return e
			}
			if e := os.Mkdir(path, 0700); e != nil {
				return e
			}
			return unix.Fstatfs(fd, out)
		}
		if _, e := s.Read(); e != capacityObservationFailed {
			t.Fatal(e)
		}
	})
}

// Constructor failures must not leak a pinned directory; observation acquisition
// failure must not turn an originally-supported startup path into a startup error.
func TestStorageCapacityConstructionFailures(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "data")
	if e := os.Mkdir(target, 0700); e != nil {
		t.Fatal(e)
	}
	count := func() int {
		entries, e := os.ReadDir("/proc/self/fd")
		if e != nil {
			t.Fatal(e)
		}
		n := 0
		for _, entry := range entries {
			name, e := os.Readlink(filepath.Join("/proc/self/fd", entry.Name()))
			if e == nil && name == target {
				n++
			}
		}
		return n
	}
	before := count()
	for i := 0; i < 5; i++ {
		_, e := OpenWithOptions(filepath.Join(target, "state.json"), OpenOptions{StartupCheck: func(string) error { return fmtError("deliberate original startup failure") }})
		if e == nil {
			t.Fatal("startup failure ignored")
		}
	}
	if got := count(); got != before {
		t.Fatalf("failed original construction leaked directory descriptors: %d -> %d", before, got)
	}
	alias := filepath.Join(root, "alias")
	if e := os.Symlink(target, alias); e != nil {
		t.Fatal(e)
	}
	g, e := Open(filepath.Join(alias, "state.json"))
	if e != nil {
		t.Fatalf("sampler acquisition changed original startup success: %v", e)
	}
	if _, ok := g.storageCapacity.(failedStorageCapacitySource); !ok {
		t.Fatalf("final symlink accepted: %T", g.storageCapacity)
	}
	report, e := g.ReadStorageCapacity(context.Background(), owner)
	if e != nil || report.Status != "unavailable" || report.Reason != "observation_failed" || report.Capacity != nil {
		t.Fatal(report, e)
	}
	g.Close()
	if got := count(); got != before {
		t.Fatalf("failed acquisition leaked descriptors: %d -> %d", before, got)
	}
	g, e = Open(filepath.Join(target, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	s := g.storageCapacity.(*linuxStorageCapacitySource)
	if count() <= before {
		t.Fatal("no pinned directory acquired")
	}
	g.Close()
	if _, e := s.file.Stat(); !errors.Is(e, os.ErrClosed) {
		t.Fatal("pinned descriptor not closed", e)
	}
	if got := count(); got != before {
		t.Fatal("successful construction/Close leaked", got, before)
	}
}

func TestStorageCapacityFrozenAbsoluteTarget(t *testing.T) {
	root := t.TempDir()
	cwd, e := os.Getwd()
	if e != nil {
		t.Fatal(e)
	}
	relative, e := filepath.Rel(cwd, filepath.Join(root, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	g, e := Open(relative)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	native, ok := g.storageCapacity.(*linuxStorageCapacitySource)
	if !ok {
		t.Fatalf("%T", g.storageCapacity)
	}
	if native.directory != root || !filepath.IsAbs(native.directory) {
		t.Fatal("target not frozen absolute", native.directory, root)
	}
}
