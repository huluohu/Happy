package main

import (
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestOpenChildChecksPathCustodyBeforeDataOpen(t *testing.T) {
	dir := t.TempDir()
	parent, err := openDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	if err := os.WriteFile(filepath.Join(dir, "regular"), []byte("owned regular fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("regular", filepath.Join(dir, "symlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "directory"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"fifo", "symlink", "directory"} {
		t.Run(name, func(t *testing.T) {
			called := false
			f, err := openChildWithRead(parent, name, 0600, -1, func(held *os.File) (*os.File, error) {
				called = true
				return nil, os.ErrInvalid
			})
			if f != nil {
				f.Close()
			}
			if f != nil || err == nil || called {
				t.Fatal("non-regular object reached data-open stage")
			}
		})
	}
	f, err := openChild(parent, "regular", 0600, -1)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil || string(b) != "owned regular fixture" {
		t.Fatalf("regular read: %q, %v", b, err)
	}

	// The admitted regular descriptor cannot be replaced by a read handle
	// to a different regular file, even with identical bytes and mode.
	if err := os.WriteFile(filepath.Join(dir, "other"), b, 0600); err != nil {
		t.Fatal(err)
	}
	f2, err := openChildWithRead(parent, "regular", 0600, -1, func(*os.File) (*os.File, error) {
		return os.Open(filepath.Join(dir, "other"))
	})
	if f2 != nil {
		f2.Close()
	}
	if f2 != nil || err == nil {
		t.Fatal("substituted read descriptor accepted")
	}
}
