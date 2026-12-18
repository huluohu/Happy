//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func mountedWire(t *testing.T, entries [][]any, payload []byte) *bytes.Reader {
	t.Helper()
	header, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	raw := binary.BigEndian.AppendUint32(nil, uint32(len(header)))
	raw = append(raw, header...)
	return bytes.NewReader(append(raw, payload...))
}

func mountedLeafHash(body []byte) string {
	digest := sha256.Sum256(body)
	return hex.EncodeToString(digest[:])
}

func restoreFixtureDir(t *testing.T, path string) (*os.File, restoreDirectory, uint32, uint32) {
	t.Helper()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	snapshot, err := restorePrivateDirectory(f, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	return f, snapshot, uid, gid
}

func TestMountedImportRealLinuxLeavesPreserveRootAndRejectUnknown(t *testing.T) {
	root := t.TempDir()
	_, before, uid, gid := restoreFixtureDir(t, root)
	key := fmt.Sprintf("%d:%d", before.st.Dev, before.st.Ino)
	data := []byte("approved native archived catalogue fixture")
	entries := [][]any{{"index.json", len(data), mountedLeafHash(data)}}
	if err := receiveDockerMountedImportAt(root, "storage", key, mountedWire(t, entries, data), uid, gid); err != nil {
		t.Fatal(err)
	}
	var after unix.Stat_t
	if unix.Stat(root, &after) != nil || after.Dev != before.st.Dev || after.Ino != before.st.Ino ||
		after.Mode != before.st.Mode {
		t.Fatal("real destination root mode or inode changed")
	}
	path := filepath.Join(root, "private-files-v1", "index.json")
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("original approved bytes were not written beneath exact child", err)
	}
	other := []byte("would clobber existing content")
	entries = [][]any{{"index.json", len(other), mountedLeafHash(other)}}
	if err := receiveDockerMountedImportAt(root, "storage", key, mountedWire(t, entries, other), uid, gid); err == nil {
		t.Fatal("receiver adopted preexisting directory or file")
	}
	got, err = os.ReadFile(path)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("repeat altered existing file", err)
	}
}

func TestMountedImportRealLinuxCollisionsDoNotFollowOrAdopt(t *testing.T) {
	root := t.TempDir()
	foreign := t.TempDir()
	dir, snapshot, uid, gid := restoreFixtureDir(t, root)
	original := []byte("real bytes in another owned directory")
	foreignFile := filepath.Join(foreign, "index.json")
	if err := os.WriteFile(foreignFile, original, 0600); err != nil {
		t.Fatal(err)
	}
	childName := filepath.Join(root, "private-files-v1")
	if err := os.Symlink(foreign, childName); err != nil {
		t.Fatal(err)
	}
	if child, _, err := createRestoreMediaChild(dir, snapshot, uid, gid); err == nil || child != nil {
		t.Fatal("preexisting child symlink was followed or adopted")
	}
	// Remove only this test-created link; ensure a valid new child may be
	// pinned, then simulate substitution after the legitimate publication.
	if err := os.Remove(childName); err != nil {
		t.Fatal(err)
	}
	child, pin, err := createRestoreMediaChild(dir, snapshot, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	defer child.Close()
	oldChild := filepath.Join(root, "retired-owned-fixture-child")
	if err := os.Rename(childName, oldChild); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(foreign, childName); err != nil {
		t.Fatal(err)
	}
	payload := []byte("approved bytes")
	leaf := restoreImportLeaf{"index.json", mountedLeafHash(payload), int64(len(payload))}
	stable := func() bool { return pin.matches(child, int(dir.Fd()), "private-files-v1", uid, gid) }
	if stable() || writeRestoreImportLeaf(child, pin, leaf, payload, uid, gid, stable) == nil {
		t.Fatal("a substituted same-device child accepted a write")
	}
	if _, err := os.Lstat(filepath.Join(oldChild, leaf.name)); !os.IsNotExist(err) {
		t.Fatal("detached original child was not fenced")
	}
	if got, err := os.ReadFile(foreignFile); err != nil || !bytes.Equal(got, original) {
		t.Fatal("other directory changed through symbolic link", err)
	}
	if err := os.Remove(childName); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(childName, 0700); err != nil {
		t.Fatal(err)
	}
	if stable() || writeRestoreImportLeaf(child, pin, leaf, payload, uid, gid, stable) == nil {
		t.Fatal("a different ordinary directory on the same device was adopted")
	}
	if entries, err := os.ReadDir(childName); err != nil || len(entries) != 0 {
		t.Fatal("replacement ordinary directory was changed", err)
	}
	// Exercise actual O_EXCL, independent of an earlier empty check.
	leafName := filepath.Join(root, "index.json")
	for _, kind := range []string{"regular", "symlink", "hardlink", "fifo"} {
		switch kind {
		case "regular":
			err = os.WriteFile(leafName, original, 0600)
		case "symlink":
			err = os.Symlink(foreignFile, leafName)
		case "hardlink":
			err = os.Link(foreignFile, leafName)
		case "fifo":
			err = unix.Mkfifo(leafName, 0600)
		}
		if err != nil {
			t.Fatal(err)
		}
		before, err := os.Lstat(leafName)
		if err != nil {
			t.Fatal(err)
		}
		if writeRestoreImportLeaf(dir, snapshot, leaf, payload, uid, gid, func() bool { return true }) == nil {
			t.Fatalf("%s colliding leaf accepted", kind)
		}
		after, err := os.Lstat(leafName)
		if err != nil || !os.SameFile(before, after) {
			t.Fatalf("%s colliding inode changed", kind)
		}
		if kind == "regular" {
			if got, err := os.ReadFile(leafName); err != nil || !bytes.Equal(got, original) {
				t.Fatal("regular collision was overwritten", err)
			}
		}
		if err := os.Remove(leafName); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := os.ReadFile(foreignFile); err != nil || !bytes.Equal(got, original) {
		t.Fatal("foreign payload was altered through a leaf link", err)
	}
}

func TestMountedImportWireRejectsPathAndUnreviewedBytes(t *testing.T) {
	root := t.TempDir()
	base, pin, uid, gid := restoreFixtureDir(t, root)
	key := fmt.Sprintf("%d:%d", pin.st.Dev, pin.st.Ino)
	body := []byte("owned bytes")
	digest := mountedLeafHash(body)
	for _, entry := range [][]any{
		{"./index.json", len(body), digest}, {"..", len(body), digest}, {"d/index.json", len(body), digest},
		{"index.json", 2<<20 + 1, digest}, {"index.json", nil, digest},
	} {
		if receiveDockerMountedImportAt(root, "storage", key, mountedWire(t, [][]any{entry}, body), uid, gid) == nil {
			t.Fatal("invalid manifest path, size or wire admitted")
		}
		if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
			t.Fatal("invalid header touched root", err)
		}
	}
	if writeRestoreImportLeaf(base, pin, restoreImportLeaf{"index.json", digest, int64(len(body))},
		[]byte("wrong bytes"), uid, gid, func() bool { return true }) == nil {
		t.Fatal("wrong checksum admitted")
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatal("wrong bytes published a name", err)
	}
}
