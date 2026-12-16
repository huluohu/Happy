//go:build linux

package core

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestHeldSMBDirectoryBoundedOwnerInputs(t *testing.T) {
	base := t.TempDir()
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(base, "proof.txt")
	if err := os.WriteFile(file, []byte("approved"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.Open(base)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	id, err := dlnaMountID(root)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := heldSMBDirectory{ctx, root, id}
	entries, err := readSMBDirectoryEntries(h.directory, h.stat, h.read, "")
	if err != nil || len(entries) != 1 || entries[0].Path != "/proof.txt" || string(entries[0].Data) != "approved" {
		t.Fatal(entries, err)
	}
	clearSMBDirectoryEntries(entries)
	expected, err := h.stat("proof.txt")
	if err != nil {
		t.Fatal(err)
	}
	bad := heldSMBDirectory{ctx, root, id + 1}
	if _, err := bad.stat("."); err == nil {
		t.Fatal("different per-entry mount witness accepted")
	}
	if _, err := h.read("../proof.txt", 8, expected); err == nil {
		t.Fatal("escaped held directory")
	}
	if _, err := h.read("proof.txt", 7, expected); err == nil {
		t.Fatal("incorrect read limit accepted")
	}
	original := filepath.Join(base, "original.txt")
	if err := os.Rename(file, original); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("different"), 0600); err != nil {
		t.Fatal(err)
	}
	if bytes, err := h.read("proof.txt", 64, expected); err == nil || bytes != nil {
		t.Fatal("bytes from a different same-mount inode entered the checked read")
	}
	if err := os.Rename(original, file); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("proof.txt", filepath.Join(base, "alias.txt")); err != nil {
		t.Fatal(err)
	}
	if entries, err := readSMBDirectoryEntries(h.directory, h.stat, h.read, ""); err == nil || entries != nil {
		t.Fatal("symbolic alias entered snapshot")
	}
	cancel()
	if _, err := h.read("proof.txt", 8, expected); err == nil {
		t.Fatal("read after cancellation")
	}
}

func TestHeldSMBDirectoryRejectsNestedMount(t *testing.T) {
	base := os.Getenv("HAPPY_TEST_SMB_NESTED_MOUNT")
	if base == "" {
		t.Skip("requires an owned isolated fixture with one nested mount")
	}
	root, err := os.Open(base)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	id, err := dlnaMountID(root)
	if err != nil {
		t.Fatal(err)
	}
	h := heldSMBDirectory{context.Background(), root, id}
	expected, err := h.stat("direct.txt")
	if err != nil {
		t.Fatal(err)
	}
	got, err := h.read("direct.txt", 64, expected)
	if err != nil || string(got) != "authorized root bytes" {
		t.Fatal("direct fixture unavailable", err)
	}
	if _, err := h.stat("nested"); err == nil {
		t.Fatal("nested mount root passed stat")
	}
	if _, err := h.read("nested/other.txt", 64, expected); err == nil {
		t.Fatal("nested mount content passed read")
	}
}

func TestNativeSMBSetupHeldSnapshot(t *testing.T) {
	media := os.Getenv("HAPPY_TEST_SMB_SETUP_MOUNT")
	if media == "" {
		t.Skip("requires an owned isolated writable non-ephemeral mount")
	}
	app, profile, pin, key, _ := smbSetupFixture(t, media)
	_, mediaPin, _ := provisionSMBSetupMarker(t, media)
	name := filepath.Join(media, "fixture-held-snapshot.txt")
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Remove(name); err != nil {
			t.Error(err)
		}
	})
	if _, err := f.WriteString("owned snapshot bytes"); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	c, err := openNativeSMBSetupCustody(profile, pin, mediaPin, app, "443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	got, accounts, err := c.snapshot(context.Background())
	if err != nil || len(accounts) != 1 || accounts[0].Username != "fixture-owner" || accounts[0].Password == "" || len(got) != 1 || got[0].Path != "/fixture-held-snapshot.txt" || string(got[0].Data) != "owned snapshot bytes" {
		t.Fatal("original pinned inputs not preserved", err)
	}
	clearSMBDirectoryEntries(got)
	clear(accounts)
	if err := os.WriteFile(key, []byte(`{"username":"fixture-owner","password":"changed-32-character-credential-not-real"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if user, secret, err := c.credential.heldValue(); err == nil || user != "" || secret != "" {
		t.Fatal("changed bytes on original credential descriptor were accepted")
	}
	got, accounts, err = c.snapshot(context.Background())
	if err == nil || got != nil || accounts != nil {
		t.Fatal("retired setup custody escaped into a snapshot")
	}
}
