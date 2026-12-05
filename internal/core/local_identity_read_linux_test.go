//go:build linux

package core

import (
	"bytes"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
)

// Test the descriptor-backed read boundary directly: a failed ancestor ACL
// check must not make unsafe-file tests pass without reaching this boundary.
// This is not proof that OpenLocalIdentity can acquire custody on this host.
func TestLocalReadPrivateFileBoundary(t *testing.T) {
	for _, kind := range []string{"safe", "file-mode", "symlink", "hardlink", "oversize", "nonregular"} {
		t.Run(kind, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "private")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			const content = "private test bytes"
			// Each case has a positive control on the same real filesystem. A host
			// unable to verify private descriptors fails here; it is never skipped.
			if err := os.WriteFile(filepath.Join(dir, "control"), []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := localRead(root, "control", len(content))
			if err != nil || !bytes.Equal(got, []byte(content)) {
				t.Fatalf("private positive control: bytes=%q error=%v", got, err)
			}
			path := filepath.Join(dir, "candidate")
			switch kind {
			case "safe":
				err = os.WriteFile(path, []byte(content), 0600)
			case "file-mode":
				err = os.WriteFile(path, []byte(content), 0644)
				if err == nil {
					err = os.Chmod(path, 0644)
				}
				if err == nil {
					var info os.FileInfo
					info, err = os.Stat(path)
					if err == nil && info.Mode().Perm() != 0644 {
						t.Fatalf("weak-mode fixture: want 0644, got %v", info.Mode())
					}
				}
			case "symlink":
				err = os.Symlink("control", path)
			case "hardlink":
				err = os.Link(filepath.Join(dir, "control"), path)
			case "oversize":
				err = os.WriteFile(path, []byte(content+"!"), 0600)
			case "nonregular":
				err = os.Mkdir(path, 0700)
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err = localRead(root, "candidate", len(content))
			if kind == "safe" {
				if err != nil || !bytes.Equal(got, []byte(content)) {
					t.Fatalf("safe read: bytes=%q error=%v", got, err)
				}
				return
			}
			var failure *Error
			if !errors.As(err, &failure) || failure.Code != "local_file_unsafe" {
				t.Fatalf("unsafe %s: want local_file_unsafe, got %v", kind, err)
			}
			if len(got) != 0 {
				t.Fatalf("unsafe %s disclosed %d bytes", kind, len(got))
			}
		})
	}
}

// Exercise the new proof on an actual tmpfs file as well as a directory. This
// does not replace the existing overlay/default-temp boundary regression.
func TestLocalReadTmpfsCompiledOutBoundary(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "happy-tmpfs-acl-proof-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	held, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	var fs unix.Statfs_t
	if err = unix.Fstatfs(int(held.Fd()), &fs); err != nil {
		t.Fatal(err)
	}
	if int64(fs.Type) != unix.TMPFS_MAGIC {
		t.Skip("no existing /tmp tmpfs fixture; no mount created")
	}
	_, access := unix.Fgetxattr(int(held.Fd()), "system.posix_acl_access", nil)
	_, defaultACL := unix.Fgetxattr(int(held.Fd()), "system.posix_acl_default", nil)
	if access != unix.EOPNOTSUPP || defaultACL != unix.EOPNOTSUPP || !linuxTmpfsACLCompiledOut() {
		t.Skip("current kernel does not qualify for compiled-out tmpfs branch")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	const content = "private synthetic bytes"
	for _, kind := range []string{"safe", "file-mode", "hardlink", "symlink", "oversize", "nonregular"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(dir, kind)
			if err := os.WriteFile(filepath.Join(dir, "control-"+kind), []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := localRead(root, "control-"+kind, len(content))
			if err != nil || !bytes.Equal(got, []byte(content)) {
				t.Fatal("tmpfs positive control", err)
			}
			switch kind {
			case "safe":
				err = os.WriteFile(path, []byte(content), 0600)
			case "file-mode":
				err = os.WriteFile(path, []byte(content), 0644)
				if err == nil {
					err = os.Chmod(path, 0644)
				}
			case "hardlink":
				err = os.Link(filepath.Join(dir, "control-"+kind), path)
			case "symlink":
				err = os.Symlink("control-"+kind, path)
			case "oversize":
				err = os.WriteFile(path, []byte(content+"!"), 0600)
			case "nonregular":
				err = os.Mkdir(path, 0700)
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err = localRead(root, kind, len(content))
			if kind == "safe" {
				if err != nil || !bytes.Equal(got, []byte(content)) {
					t.Fatal("safe tmpfs read", err)
				}
				return
			}
			var failure *Error
			if !errors.As(err, &failure) || failure.Code != "local_file_unsafe" || len(got) != 0 {
				t.Fatalf("unsafe tmpfs %s: got %d bytes/error=%v", kind, len(got), err)
			}
		})
	}
	t.Log("NATIVE tmpfs directory/file proof preserves private mode/link/path/size/type boundary")
}
