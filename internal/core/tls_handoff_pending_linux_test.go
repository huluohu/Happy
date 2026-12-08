//go:build linux

package core

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManagedHandoffPendingAndSpentAreDistinct(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	handle, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer handle.Close()
	before, after := strings.Repeat("1", 64), strings.Repeat("2", 64)
	src := filepath.Join(dir, "scope")
	raw := []byte("synthetic pinned scope")
	if err := os.WriteFile(src, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	scope := &handoffScope{cfg: handoffProfile{Version: 3, Previous: before, Next: after, SiteOrigin: "https://owned.test:18080", GuardDirectory: dir}, source: src, digest: sha256.Sum256(raw), guard: root, generation: 1}
	if err := scope.storePending(handle); err != nil {
		t.Fatal(err)
	}
	p, err := scope.pendingRecord()
	if err != nil || p.Before != before || p.After != after {
		t.Fatalf("pending not exact: %+v %v", p, err)
	}
	if j, _ := scope.record(); j.After != "" {
		t.Fatal("queue was incorrectly spent")
	}
	if err = scope.spendPending(handle); err != nil {
		t.Fatal(err)
	}
	if p, err = scope.pendingRecord(); err != nil || p.After != "" {
		t.Fatal("spent queue could be redispatched")
	}
	if j, _ := scope.record(); j.After != after {
		t.Fatal("dispatch has no durable fence")
	}
	if err := scope.spendPending(handle); err == nil {
		t.Fatal("attempt was spent twice")
	}
}
