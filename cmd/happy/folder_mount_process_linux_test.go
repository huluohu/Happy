//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	"happy.local/happy/internal/core"
)

func TestMountedEnrolledFoldersHTTPRestartOwnedLinux(t *testing.T) {
	if os.Getenv("HAPPY_OWNED_MOUNT_WITNESS") != "1" {
		t.Skip("requires an owned disposable Linux mount namespace")
	}
	root := t.TempDir()
	target, original, replacement := filepath.Join(root, "media"), filepath.Join(root, "original"), filepath.Join(root, "replacement")
	for _, path := range []string{target, original, replacement} {
		if e := os.Mkdir(path, 0700); e != nil {
			t.Fatal(e)
		}
	}
	bound := false
	change := func(t *testing.T, mode string) {
		t.Helper()
		if bound {
			if e := unix.Unmount(target, 0); e != nil {
				t.Fatal(e)
			}
			bound = false
		}
		if mode == "absent" {
			return
		}
		src := original
		if mode == "replacement" || mode == "replacement-readonly" {
			src = replacement
		}
		if e := unix.Mount(src, target, "", unix.MS_BIND, ""); e != nil {
			t.Fatal(e)
		}
		bound = true
		if mode == "readonly" || mode == "replacement-readonly" {
			// A bind remount must not relax inherited mount restrictions.
			// In an unprivileged owned namespace the kernel locks them.
			flags := uintptr(unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC)
			if e := unix.Mount("", target, "", flags, ""); e != nil {
				t.Fatal(e)
			}
			var effective unix.Statfs_t
			if e := unix.Statfs(target, &effective); e != nil || effective.Flags&unix.ST_RDONLY == 0 {
				t.Fatal("fixture mount is not read-only", e)
			}
		}
	}
	t.Cleanup(func() { change(t, "absent") })
	testNativeEnrolledFoldersHTTPRestart(t, func(t *testing.T, dir, input string) {
		c, e := core.OpenLocalIdentity(filepath.Join(dir, "state.json"), nil)
		if e != nil {
			t.Fatal(e)
		}
		e = c.EnrollOwnedFoldersOnMount(t.Context(), input, target, func(core.LocalFolderEnrollmentPlan) bool {
			t.Error("ordinary directory reached confirmation")
			return true
		})
		c.Close()
		if e == nil {
			t.Fatal("unattached root enrolled")
		}
		change(t, "original")
		confirmFolderEnrollmentPTY(t, dir, input, target)
		for _, p := range []string{filepath.Join(dir, "file-folders-enrolled-v1.json"), filepath.Join(original, "private-files-v1", "index.json")} {
			if _, e := os.Stat(p); e != nil {
				t.Fatal(e)
			}
		}
		if _, e := os.Lstat(filepath.Join(dir, "private-folders-v1")); !os.IsNotExist(e) {
			t.Fatal("external library also wrote data into the state directory")
		}
	}, folderRestartStorageFixture{path: target, change: change})
}
