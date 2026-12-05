package main

import (
	"os"
	"path/filepath"
	"testing"

	"happy.local/happy/internal/core"
)

func TestFRPPeerMaterialWatchOnlyAdmitsOriginalPrivateGeneration(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "credentials")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"ca.pem", "role-cert.pem", "role-key.pem", "token", "visitor-secret"} {
		if err := os.WriteFile(filepath.Join(directory, file), []byte(file), 0600); err != nil {
			t.Fatal(err)
		}
	}
	initial, err := core.ReadFRPPeerMaterial(directory, true)
	if err != nil {
		t.Fatal(err)
	}
	watch := newFRPPeerMaterialWatch(directory, true, initial)
	defer clear(watch.key[:])
	for _, b := range initial {
		clear(b)
	}
	if !watch.current() {
		t.Fatal("unchanged local material already revoked")
	}
	src := filepath.Join(directory, "visitor-secret")
	swap := filepath.Join(directory, "replacement")
	if err := os.WriteFile(swap, []byte("visitor-secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(swap, src); err != nil {
		t.Fatal(err)
	}
	if !watch.current() {
		t.Fatal("same private contents should not revoke")
	}
	if err := os.Chmod(src, 0644); err != nil {
		t.Fatal(err)
	}
	if watch.current() {
		t.Fatal("nonprivate material was admitted")
	}
	if err := os.Chmod(src, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("different"), 0600); err != nil {
		t.Fatal(err)
	}
	if watch.current() {
		t.Fatal("new authority was implicitly admitted")
	}
}
