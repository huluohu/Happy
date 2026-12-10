//go:build linux

package core

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDLNAAnonymousSpoolCompatibilityDoesNotNameMedia(t *testing.T) {
	for _, scenario := range []string{"unlink-confirmed", "unlink-refused", "sync-refused"} {
		t.Run(scenario, func(t *testing.T) {
			path := t.TempDir()
			root, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			checked, synced := false, false
			f, e := dlnaAnonymousAt(int(root.Fd()), func(dir int, name string, flags int, mode uint32) (int, error) {
				if flags&unix.O_TMPFILE == unix.O_TMPFILE {
					return -1, unix.EOPNOTSUPP
				}
				return unix.Openat(dir, name, flags, mode)
			}, func(dir int, name string, flags int) error {
				var marker unix.Stat_t
				if e := unix.Fstatat(dir, name, &marker, unix.AT_SYMLINK_NOFOLLOW); e != nil || marker.Size != 0 || marker.Mode != unix.S_IFREG|0600 {
					t.Fatalf("fallback opened nonempty or public marker: %+v %v", marker, e)
				}
				checked = true
				if scenario == "unlink-refused" {
					return unix.EPERM
				}
				return unix.Unlinkat(dir, name, flags)
			}, func(dir int) error {
				synced = true
				entries, err := os.ReadDir(path)
				if err != nil || len(entries) != 0 {
					t.Fatal("sync began before unlink", err)
				}
				if scenario == "sync-refused" {
					return unix.EIO
				}
				return unix.Fsync(dir)
			})
			if !checked {
				t.Fatal("fallback never verified its empty marker")
			}
			entries, err := os.ReadDir(path)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "unlink-refused" {
				if f != nil || e == nil || len(entries) != 1 || synced {
					t.Fatal("failed unlink handed out a capability", f, e, len(entries))
				}
				meta, err := entries[0].Info()
				if err != nil || meta.Size() != 0 {
					t.Fatal("failed unlink leaked media bytes", err)
				}
				return
			}
			if scenario == "sync-refused" {
				if !synced || f != nil || e == nil || len(entries) != 0 {
					t.Fatal("failed sync handed out a capability", f, e, len(entries))
				}
				return
			}
			if !synced || f == nil || e != nil || len(entries) != 0 {
				t.Fatal("unlink-confirmed fallback left a name", f, e, len(entries))
			}
			defer f.Close()
			if _, e = f.WriteString("only on anonymous FD"); e != nil {
				t.Fatal(e)
			}
			entries, e = os.ReadDir(path)
			if e != nil || len(entries) != 0 {
				t.Fatal("media bytes acquired a name", e, len(entries))
			}
		})
	}
}

func TestDLNASpoolDoesNotFallbackOnCapacityOrPermissionsErrors(t *testing.T) {
	for _, errno := range []error{unix.ENOSPC, unix.EDQUOT, unix.EROFS, unix.EACCES} {
		calls := 0
		f, err := dlnaAnonymousAt(123, func(int, string, int, uint32) (int, error) { calls++; return -1, errno }, func(int, string, int) error { t.Fatal("unexpected unlink"); return nil }, func(int) error { t.Fatal("unexpected sync"); return nil })
		if f != nil || !errors.Is(err, errno) || calls != 1 {
			t.Fatal("allocation error led to a named fallback", f, err, calls)
		}
	}
}
