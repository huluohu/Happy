package core

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalPendingJournalAlwaysBlocksNormalStartup(t *testing.T) {
	for _, kind := range []string{"malformed", "directory", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			dir := localPrivateDir(t)
			path := filepath.Join(dir, "state.json")
			if e := os.WriteFile(path, []byte(localEmptyState), 0600); e != nil {
				t.Fatal(e)
			}
			pending := path + ".identity-pending"
			switch kind {
			case "malformed":
				os.WriteFile(pending, []byte("not a transition"), 0600)
			case "directory":
				os.Mkdir(pending, 0700)
			case "symlink":
				os.Symlink("missing", pending)
			}
			g, e := Open(path)
			if e == nil {
				g.Close()
				t.Fatal("pending transition admitted normal startup")
			}
			if e.Error() != "identity_recovery_required" {
				t.Fatal("wrong startup fence", e)
			}
			raw, e := os.ReadFile(path)
			if e != nil || string(raw) != localEmptyState {
				t.Fatal("fenced startup rewrote state", e)
			}
		})
	}
}

func TestLocalRootAtomicWriteAndReadArePrivateAndExact(t *testing.T) {
	dir := localPrivateDir(t)
	c, e := OpenLocalIdentity(filepath.Join(dir, "state.json"), nil)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	raw := []byte("isolated transaction bytes")
	if e = c.atomicWrite(localJournalName, raw); e != nil {
		t.Fatal(e)
	}
	got, e := localRead(c.root, localJournalName, 1024)
	if e != nil || !bytes.Equal(got, raw) {
		t.Fatal("atomic private bytes differ", e)
	}
	info, e := os.Lstat(filepath.Join(dir, localJournalName))
	if e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("private write mode", e)
	}
	if e = c.atomicWrite("unrelated", raw); e == nil {
		t.Fatal("arbitrary output accepted")
	}
}
