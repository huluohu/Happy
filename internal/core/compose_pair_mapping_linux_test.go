//go:build linux

package core

import (
	"os"
	"path/filepath"
	"testing"
)

func TestComposePairMappingIsPrivateDedicatedAndPinned(t *testing.T) {
	data := t.TempDir()
	if err := os.Chmod(data, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", ".", "..", "root/peer", "../files", "FOO", "-peer", "peer-", "a.b", "/tmp", "private_issuer", "a\x00b"} {
		if validComposeMappingName(name) {
			t.Fatalf("unsafe directory name admitted: %q", name)
		}
	}
	for _, name := range []string{"a", "app-beta-3", "proxy2"} {
		if !validComposeMappingName(name) {
			t.Fatalf("usable directory name refused: %q", name)
		}
	}
	base := filepath.Join(data, composeMappingSubdir)
	inode, info, err := openComposeMapping(data, "consumer", true)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0700 || inode.Inode == 0 {
		t.Fatal("new directory not private or pinned")
	}
	again, live, err := openComposeMapping(data, "consumer", false)
	if err != nil || inode != again || !os.SameFile(info, live) {
		t.Fatal("same directory did not reconcile:", err)
	}
	if _, _, err = openComposeMapping(data, "consumer", true); err == nil {
		t.Fatal("reused an existing output as a new grant")
	}
	if err = os.Rename(filepath.Join(base, "consumer"), filepath.Join(base, "replaced")); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink("replaced", filepath.Join(base, "consumer")); err != nil {
		t.Fatal(err)
	}
	if _, _, err = openComposeMapping(data, "consumer", false); err == nil {
		t.Fatal("followed symlink")
	}
	if err = os.Remove(filepath.Join(base, "consumer")); err != nil {
		t.Fatal(err)
	}
	replacement, _, err := openComposeMapping(data, "consumer", true)
	if err != nil || replacement == inode {
		t.Fatal("cannot distinguish replaced output directory", err)
	}
	if err = os.Chmod(base, 0755); err != nil {
		t.Fatal(err)
	}
	if _, _, err = openComposeMapping(data, "consumer", false); err == nil {
		t.Fatal("insecure parent accepted")
	}
}
