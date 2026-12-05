package core

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestDAVRecoveryCopyRetainedAndVerifiedAfterReopen(t *testing.T) {
	base := t.TempDir()
	data, recovery := filepath.Join(base, "data"), filepath.Join(base, "recovery")
	for _, p := range []string{data, recovery} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	storage, err := OpenNativeDAVRecovery(recovery, data)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte{0, 255, 128, 10}
	item := DAVRecoveryItem{SourceID: "dav-00000000000000000000000000000001", Folder: []string{"文档"}, Name: "原稿.bin", ETag: `"version-1"`}
	sum := sha256.Sum256(payload)
	key, err := storage.Save(item, sum, payload)
	if err != nil {
		t.Fatal(err)
	}
	next, err := OpenNativeDAVRecovery(recovery, data)
	if err != nil || next.Verify(key, item, sum) != nil {
		t.Fatal("committed copy not verifiable after reopen", err)
	}
	raw, err := os.ReadFile(filepath.Join(recovery, key, "file"))
	if err != nil || !bytes.Equal(raw, payload) {
		t.Fatal("recovery file bytes differ", err)
	}
	if second, e := next.Save(item, sum, payload); e != nil || second != key {
		t.Fatal("exact version retry must preserve existing copy", e)
	}
	item.ETag = `"version-2"`
	if next.Verify(key, item, sum) == nil {
		t.Fatal("another version accepted")
	}
	item.ETag = `"version-1"`
	if e := os.Chmod(filepath.Join(recovery, key, "file"), 0644); e != nil {
		t.Fatal(e)
	}
	if next.Verify(key, item, sum) == nil {
		t.Fatal("unsafe backup accepted")
	}
}

func TestDAVRecoveryCapacityDoesNotEvict(t *testing.T) {
	root := t.TempDir()
	recovery, data := filepath.Join(root, "safe"), filepath.Join(root, "native")
	for _, dir := range []string{data, recovery} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	store, err := OpenNativeDAVRecovery(recovery, data)
	if err != nil {
		t.Fatal(err)
	}
	item := DAVRecoveryItem{SourceID: "dav-00000000000000000000000000000001", Folder: []string{}, Name: "original", ETag: `"v1"`}
	sum := sha256.Sum256([]byte{})
	id, err := store.Save(item, sum, []byte{})
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i < maxDAVRecoveryEntries; i++ {
		if err := os.Mkdir(filepath.Join(recovery, fmt.Sprintf("fixture-%d", i)), 0700); err != nil {
			t.Fatal(err)
		}
	}
	after := item
	after.Name = "new"
	if _, err := store.Save(after, sum, []byte{}); !errors.Is(err, ErrDAVRecoveryFull) {
		t.Fatal("expected refusal", err)
	}
	preview, empty, err := store.ReadVerified(id)
	if err != nil || preview.BackupID != id || preview.Bytes != 0 || empty == nil || len(empty) != 0 {
		t.Fatal("empty backup was not returned as an exact empty file", err)
	}
	if err := store.Verify(id, item, sum); err != nil {
		t.Fatal("original copy evicted", err)
	}
}
