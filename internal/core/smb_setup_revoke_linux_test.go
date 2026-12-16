//go:build linux

package core

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestSMBWorkspaceRevokeMovesOnlyReviewedAppSelection(t *testing.T) {
	dir := t.TempDir()
	active, archived := filepath.Join(dir, nativeSMBSetupFile), filepath.Join(dir, smbWorkspaceRevokedFile)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	fd, err := siteOpen(root, ".")
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	mount, err := dlnaMountID(fd)
	if err != nil || mount == 0 {
		t.Fatal("test could not observe its real application directory", err)
	}
	m := &NativeSMBSetup{app: root, appPath: dir, appMount: mount}
	// This checks file publication, not physical media admission, a
	// writable mount, or the formation of a real owner approval.
	original := []byte("synthetic app selection of exact workspace")
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string, expected []byte) {
		t.Helper()
		if raw, err := os.ReadFile(path); err != nil || !bytes.Equal(raw, expected) {
			t.Fatal("unexpected application record", err)
		}
	}
	stat := func(path string) os.FileInfo {
		t.Helper()
		v, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	write(active, original)
	info := stat(active)
	authorized := func() bool { return true }
	if err := m.moveWorkspaceSelection(fd, info, original, func() bool { return false }); err == nil {
		t.Fatal("withdrawal proceeded without the retained owner confirmation")
	}
	read(active, original)
	// An existing target cannot be overwritten even when its bytes match.
	write(archived, original)
	if err := m.moveWorkspaceSelection(fd, info, original, authorized); err == nil {
		t.Fatal("existing archive was overwritten")
	}
	read(active, original)
	read(archived, original)
	if err := os.Remove(archived); err != nil {
		t.Fatal(err)
	}
	// Changing the source in place cannot produce a revocation receipt.
	changed := []byte("changed synthetic selection")
	write(active, changed)
	if err := m.moveWorkspaceSelection(fd, info, original, authorized); err == nil {
		t.Fatal("changed source was moved")
	}
	read(active, changed)
	// An equal-content replacement directory entry does not inherit review.
	if err := os.Rename(active, active+".old"); err != nil {
		t.Fatal(err)
	}
	write(active, original)
	if err := m.moveWorkspaceSelection(fd, info, original, authorized); err == nil {
		t.Fatal("replacement inode was moved")
	}
	verified := stat(active)
	if err := m.moveWorkspaceSelection(fd, verified, original, authorized); err != nil {
		t.Fatal("owned exact source was not revoked", err)
	}
	if _, err := os.Lstat(active); !os.IsNotExist(err) {
		t.Fatal("old V4 could still read the active selection", err)
	}
	if !os.SameFile(verified, stat(archived)) {
		t.Fatal("archive was not the original inode")
	}
	read(archived, original)
	if err := m.moveWorkspaceSelection(fd, verified, original, authorized); err == nil {
		t.Fatal("withdrawal was replayed")
	}
	read(archived, original)
}
