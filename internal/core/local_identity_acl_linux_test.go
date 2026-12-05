//go:build linux

package core

import (
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"testing"
)

// Exhaustive errno/FS matrix: removing either exact errno gate, FS allowlist,
// or proof requirement must fail, including positive zero-length attributes (nil).
func TestLocalACLObservationDecision(t *testing.T) {
	errors := []error{unix.ENODATA, unix.EOPNOTSUPP, nil, unix.EPERM, unix.EACCES, unix.EIO, fmt.Errorf("wrapped: %w", unix.ENODATA), fmt.Errorf("wrapped: %w", unix.EOPNOTSUPP)}
	for _, fs := range []int64{unix.TMPFS_MAGIC, unix.EXT4_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.OVERLAYFS_SUPER_MAGIC, unix.NFS_SUPER_MAGIC, 0} {
		for i, a := range errors {
			for j, b := range errors {
				for _, proof := range []bool{false, true} {
					t.Run(fmt.Sprintf("fs%x-a%d-b%d-proof%t", fs, i, j, proof), func(t *testing.T) {
						allowedFS := fs == unix.TMPFS_MAGIC || fs == unix.EXT4_SUPER_MAGIC || fs == unix.BTRFS_SUPER_MAGIC || fs == unix.XFS_SUPER_MAGIC || fs == unix.OVERLAYFS_SUPER_MAGIC
						fallback := fs == unix.TMPFS_MAGIC && a == unix.EOPNOTSUPP && b == unix.EOPNOTSUPP
						want := allowedFS && ((a == unix.ENODATA && b == unix.ENODATA) || (fallback && proof))
						calls := 0
						got := localACLObservationAllowed(fs, a, b, func() bool { calls++; return proof })
						wantCalls := 0
						if fallback {
							wantCalls = 1
						}
						if got != want || calls != wantCalls {
							t.Fatalf("got allowed=%t calls=%d; want allowed=%t calls=%d", got, calls, want, wantCalls)
						}
					})
				}
			}
		}
	}
}
func TestLocalDescriptorACLClosedFD(t *testing.T) {
	f, e := os.CreateTemp(t.TempDir(), "closed")
	if e != nil {
		t.Fatal(e)
	}
	f.Close()
	if localDescriptorACL(f) {
		t.Fatal("closed descriptor accepted")
	}
}

// This narrower assertion protects the shared predicate itself. localRead also
// checks the final named mode, so read-only tests alone can hide its regression.
func TestLocalPrivateDescriptorModeBoundary(t *testing.T) {
	f, e := os.CreateTemp(t.TempDir(), "private")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		t.Fatal(e)
	}
	if !localPrivateFile(f, info) {
		t.Fatal("private descriptor positive control refused")
	}
	if e = f.Chmod(0644); e != nil {
		t.Fatal(e)
	}
	info, e = f.Stat()
	if e != nil {
		t.Fatal(e)
	}
	if localPrivateFile(f, info) {
		t.Fatal("shared predicate accepted nonprivate descriptor mode")
	}
}
