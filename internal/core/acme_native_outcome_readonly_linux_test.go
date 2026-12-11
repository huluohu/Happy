//go:build linux

package core

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestACMEOutcomeReadOnlyLockKeepsExclusiveVaultCustody(t *testing.T) {
	dir, master, binding := acmeVaultFixture(t)
	initial, err := CreateACMEVault(dir, master, binding)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = initial.EnableRecoveryStore(binding, "outcome-fixture"); err != nil {
		initial.Close()
		t.Fatal(err)
	}
	initial.Close()
	names := []string{"vault.lock", "vault.json", "vault.journal", "recovery.json", "recovery.journal"}
	before := make(map[string][]byte, len(names))
	for _, name := range names {
		before[name], err = os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
	}
	view, err := openACMEVaultForOutcome(dir, master, binding)
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	mode, err := unix.FcntlInt(view.lock.Fd(), unix.F_GETFL, 0)
	if err != nil || mode&unix.O_ACCMODE != unix.O_RDONLY {
		t.Fatalf("outcome lock is not a read-only descriptor: %d %v", mode, err)
	}
	if _, err = view.RecoveryStore(binding, "outcome-fixture"); err != nil {
		t.Fatal(err)
	}
	if writer, err := OpenACMEVault(dir, master, binding); err == nil {
		writer.Close()
		t.Fatal("writer entered while outcome held the exclusive lock")
	}
	view.Close()
	for _, name := range names {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !bytes.Equal(before[name], got) {
			t.Fatalf("inspection changed sealed fixture member %s", name)
		}
	}
	writer, err := OpenACMEVault(dir, master, binding)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	mode, err = unix.FcntlInt(writer.lock.Fd(), unix.F_GETFL, 0)
	if err != nil || mode&unix.O_ACCMODE != unix.O_RDWR {
		t.Fatalf("ordinary vault lock changed: %d %v", mode, err)
	}
}

func TestACMEOutcomeMissingLockDoesNotCreateVaultState(t *testing.T) {
	dir, master, binding := acmeVaultFixture(t)
	created, err := CreateACMEVault(dir, master, binding)
	if err != nil {
		t.Fatal(err)
	}
	created.Close()
	lock := filepath.Join(dir, "vault.lock")
	if err = os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if view, e := openACMEVaultForOutcome(dir, master, binding); view != nil || !os.IsNotExist(e) {
		if view != nil {
			view.Close()
		}
		t.Fatalf("outcome did not stop at the missing existing lock: %v", e)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if fd, e := acmeVaultLock(root, true, true); fd != nil || e == nil {
		if fd != nil {
			fd.Close()
		}
		t.Fatal("read-only lock admitted create mode")
	}
	after, err := os.ReadDir(dir)
	if err != nil || len(before) != len(after) {
		t.Fatalf("read-only attempts changed vault directory: %v", err)
	}
	for i, entry := range before {
		if after[i].Name() != entry.Name() || after[i].Type() != entry.Type() {
			t.Fatalf("read-only attempts changed vault member %q", entry.Name())
		}
	}
	if _, err = os.Lstat(lock); !os.IsNotExist(err) {
		t.Fatalf("read-only attempts created a lock: %v", err)
	}
}
