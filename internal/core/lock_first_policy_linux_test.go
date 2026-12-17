//go:build linux

package core

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestFirstPolicyAndInitialStateLockPublicationAreMutuallyExclusive(t *testing.T) {
	d := t.TempDir()
	path := filepath.Join(d, "state.json")
	dir, err := os.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	setLock := func(op int) error { return syscall.Flock(int(dir.Fd()), op|syscall.LOCK_NB) }
	if err = setLock(syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	if state, err := lockState(path); err == nil || err.Error() != "state_locked" {
		if state != nil {
			state.Close()
		}
		t.Fatalf("initial state lock creation ran under exclusive first-policy custody: %v", err)
	}
	if _, err := os.Lstat(path + ".lock"); !os.IsNotExist(err) {
		t.Fatal("blocked first startup created a lock file", err)
	}
	if err = setLock(syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	// This is the actual shared guard used by lockState before it opens the
	// durable state lock. The opposite ordering must also refuse.
	publishing, err := firstStatePublication(path)
	if err != nil || publishing == nil {
		t.Fatal("initial state publication guard missing", err)
	}
	if err = setLock(syscall.LOCK_EX); err == nil {
		setLock(syscall.LOCK_UN)
		publishing.Close()
		t.Fatal("exclusive first-policy custody overlapped initial state publication")
	}
	publishing.Close()

	state, err := lockState(path)
	if err != nil {
		t.Fatal(err)
	}
	before, err := state.Stat()
	if err != nil {
		t.Fatal(err)
	}
	state.Close()
	// Existing locks retain their previous semantics. The separate first
	// policy writer already refuses a directory containing this name.
	if err = setLock(syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	state, err = lockState(path)
	if err != nil {
		t.Fatal("established state lock unnecessarily depends on first-policy guard", err)
	}
	defer state.Close()
	after, err := state.Stat()
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("established lock inode changed", err)
	}
}
