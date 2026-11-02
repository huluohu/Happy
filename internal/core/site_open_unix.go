//go:build linux || darwin

package core

import (
	"os"
	"syscall"
)

// Root.OpenFile resolves in-root symlinks even with O_NOFOLLOW. Compare both
// named metadata and the opened inode; confinement remains enforced by Root.
// O_NONBLOCK prevents a regular-file-to-FIFO race from hanging imports.
func siteOpen(root *os.Root, name string) (*os.File, error) {
	before, e := root.Lstat(name)
	if e != nil || before.Mode()&os.ModeSymlink != 0 || (!before.IsDir() && !before.Mode().IsRegular()) {
		return nil, fail("unsafe_site_entry")
	}
	file, e := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	actual, e := file.Stat()
	after, le := root.Lstat(name)
	if e != nil || le != nil || after.Mode()&os.ModeSymlink != 0 || !os.SameFile(before, actual) || !os.SameFile(after, actual) {
		file.Close()
		return nil, fail("site_changed")
	}
	return file, nil
}
