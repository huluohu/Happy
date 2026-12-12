//go:build linux

package native

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// Only a private fixture and real advisory locks, never a systemd unit.
// The production caller additionally uses linuxFS ancestry/mount/ACL checks.
func TestNativeRestartV2ReadLease(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, "state.json.lock")
	if err := os.WriteFile(name, nil, 0600); err != nil {
		t.Fatal(err)
	}
	open := func(path string) *os.File {
		t.Helper()
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	identity := func(f *os.File) ObjectIdentity {
		t.Helper()
		s, e := linuxIdentity(int(f.Fd()))
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	directory, lock, peer := open(dir), open(name), open(name)
	root, id := identity(directory), identity(lock)
	owner := Owner{UID: id.UID, GID: id.GID}
	peerLock := func(mode int) error { return unix.Flock(int(peer.Fd()), mode|unix.LOCK_NB) }
	stat := func(n string) (ObjectIdentity, error) {
		f, e := os.OpenFile(n, os.O_RDONLY|unix.O_NOFOLLOW, 0)
		if e != nil {
			return ObjectIdentity{}, e
		}
		defer f.Close()
		return linuxIdentity(int(f.Fd()))
	}
	check := func() error { return verifyRestartReadLease(stat, dir, root, id) }
	if err := peerLock(unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	if acquireRestartReadLease(lock, owner, root, id) == nil {
		t.Fatal("busy writer admitted")
	}
	if err := peerLock(unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	wrong := owner
	wrong.UID++
	if acquireRestartReadLease(lock, wrong, root, id) == nil {
		t.Fatal("wrong owner")
	}
	if err := acquireRestartReadLease(lock, owner, root, id); err != nil {
		t.Fatal(err)
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(peerLock(unix.LOCK_EX), unix.EWOULDBLOCK) {
		t.Fatal("writer not excluded")
	}
	if err := peerLock(unix.LOCK_SH); err != nil {
		t.Fatal("not shared", err)
	}
	if err := peerLock(unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if err := peerLock(unix.LOCK_EX); err != nil {
		t.Fatal("still held", err)
	}
	if err := peerLock(unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(name, name+".kept"); err != nil {
		t.Fatal(err)
	}
	if check() == nil {
		t.Fatal("missing lock accepted")
	}
	if _, err := os.Lstat(name); !os.IsNotExist(err) {
		t.Fatal("missing lock recreated")
	}
	if err := os.Symlink(name+".kept", name); err != nil {
		t.Fatal(err)
	}
	if check() == nil {
		t.Fatal("same inode via symlink accepted")
	}
	if err := os.Rename(name, name+".link"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if check() == nil {
		t.Fatal("replacement inode accepted")
	}
}
