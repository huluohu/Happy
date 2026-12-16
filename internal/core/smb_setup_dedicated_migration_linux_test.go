//go:build linux

package core

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSMBExchangeLegacySelectionPreservesExactOldInode(t *testing.T) {
	path := t.TempDir()
	active, archive := filepath.Join(path, nativeSMBSetupFile), filepath.Join(path, smbLegacyMigrationFile)
	reviewed := []byte(`{"schema":2,"selection":"owned fixture V2"}`)
	candidate := []byte(`{"schema":3,"selection":"owned fixture V3"}`)
	if err := os.WriteFile(active, reviewed, 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	dir, err := siteOpen(root, ".")
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	mount, err := dlnaMountID(dir)
	if err != nil {
		t.Fatal(err)
	}
	m := &NativeSMBSetup{app: root, appMount: mount}
	info, err := os.Stat(active)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.exchangeLegacySelection(dir, info, reviewed, candidate, func() bool { return false }); err == nil {
		t.Fatal("unauthorized exchange")
	}
	if err := os.WriteFile(archive, []byte("unrelated archive"), 0600); err != nil {
		t.Fatal(err)
	}
	allow := func() bool { return true }
	if err := m.exchangeLegacySelection(dir, info, reviewed, candidate, allow); err == nil {
		t.Fatal("replaced a pre-existing archive")
	}
	if got, e := os.ReadFile(archive); e != nil || string(got) != "unrelated archive" {
		t.Fatal("existing archive was touched", e)
	}
	if err := os.Remove(archive); err != nil {
		t.Fatal(err)
	}
	if err := m.exchangeLegacySelection(dir, info, []byte("stale"), candidate, allow); err == nil {
		t.Fatal("approved stale bytes")
	}
	replacement := filepath.Join(path, "same-bytes-new-ino")
	if err := os.WriteFile(replacement, reviewed, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, active); err != nil {
		t.Fatal(err)
	}
	if err := m.exchangeLegacySelection(dir, info, reviewed, candidate, allow); err == nil {
		t.Fatal("approved a different inode")
	}
	info, err = os.Stat(active)
	if err != nil {
		t.Fatal(err)
	}
	// Expiry or cancellation can occur after Linkat, before exchange.
	// The active legacy selection remains exact and the candidate is inert.
	checks := 0
	if err := m.exchangeLegacySelection(dir, info, reviewed, candidate, func() bool {
		checks++
		return checks < 3
	}); err == nil || err.Error() != "smb_setup_unknown" {
		t.Fatal("expected interrupted publication", err)
	}
	staged, e := os.Stat(archive)
	if e != nil {
		t.Fatal("exact pending candidate missing", e)
	}
	if got, e := os.Stat(active); e != nil || !os.SameFile(got, info) {
		t.Fatal("interruption replaced old active inode", e)
	}
	if got, e := os.ReadFile(active); e != nil || string(got) != string(reviewed) {
		t.Fatal("interruption changed active bytes", e)
	}
	if got, e := os.ReadFile(archive); e != nil || string(got) != string(candidate) {
		t.Fatal("pending candidate is not exact", e)
	}
	if err := m.exchangeLegacySelection(dir, info, reviewed, candidate, allow); err != nil {
		t.Fatal("fresh authorization could not use the exact staged candidate", err)
	}
	if got, e := os.Stat(active); e != nil || !os.SameFile(got, staged) {
		t.Fatal("fresh review rewrote a valid staged candidate", e)
	}
	before, e := os.Stat(archive)
	if e != nil || !os.SameFile(before, info) {
		t.Fatal("original inactive inode not preserved", e)
	}
	if got, e := os.ReadFile(archive); e != nil || string(got) != string(reviewed) {
		t.Fatal("original bytes not preserved", e)
	}
	if got, e := os.ReadFile(active); e != nil || string(got) != string(candidate) {
		t.Fatal("atomic new active bytes absent", e)
	}
	if err := m.exchangeLegacySelection(dir, info, reviewed, candidate, allow); err == nil {
		t.Fatal("replayed old approval")
	}
}
