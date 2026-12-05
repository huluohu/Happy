package cloudstorage

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestGoogleContainerJournalPinnedAndExclusive(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	var fs unix.Statfs_t
	if unix.Statfs(dir, &fs) != nil {
		t.Fatal("stat filesystem")
	}
	if fs.Type != unix.EXT4_SUPER_MAGIC && fs.Type != unix.XFS_SUPER_MAGIC && fs.Type != unix.BTRFS_SUPER_MAGIC {
		t.Skip("requires approved local ext4/XFS/Btrfs (set TMPDIR)")
	}
	app, folder := "owned.apps.googleusercontent.com", "testFolder"
	seed := strings.Repeat("a", 64)
	marker := filepath.Join(dir, googleContainerMarker)
	if e := os.WriteFile(marker, []byte(seed), 0400); e != nil {
		t.Fatal(e)
	}
	root, _ := os.Stat(dir)
	m, _ := os.Stat(marker)
	binding := googleContainerBinding(root, m, seed, app, folder)
	open := func(path, token, userApp, where string) *googleContainerJournal {
		t.Helper()
		j, e := openGoogleContainerJournal(path, token, userApp, where)
		if e != nil {
			return nil
		}
		return j.(*googleContainerJournal)
	}
	j := open(dir, binding, app, folder)
	if j == nil {
		t.Fatal("could not open original")
	}
	if open(dir, binding, app, folder) != nil {
		t.Fatal("second instance obtained live journal")
	}
	digest := sha256.Sum256([]byte("owned"))
	a := googleCreateAttempt{"ownedID", folder, "test.txt", hex.EncodeToString(digest[:]), 5}
	if e := j.reserveGoogle(app, a); e != nil {
		t.Fatal(e)
	}
	j.close()
	for _, pair := range [][2]string{{app, "otherFolder"}, {"other.apps.googleusercontent.com", folder}} {
		if open(dir, binding, pair[0], pair[1]) != nil {
			t.Fatal("changed scope accepted")
		}
	}
	clone := t.TempDir()
	if e := os.Chmod(clone, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(clone, googleContainerMarker), []byte(seed), 0400); e != nil {
		t.Fatal(e)
	}
	if open(clone, binding, app, folder) != nil {
		t.Fatal("copied marker accepted")
	}
	j = open(dir, binding, app, folder)
	if j == nil {
		t.Fatal("original cannot reopen")
	}
	defer j.close()
	if old, e := j.findGoogle(app, folder, a.Name); e != nil || old != a {
		t.Fatalf("old result missing %v", e)
	}
	if e := j.reserveGoogle(app, a); e == nil {
		t.Fatal("duplicate accepted")
	}
	if e := os.Rename(marker, marker+".retained"); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(marker, []byte(seed), 0400); e != nil {
		t.Fatal(e)
	}
	if j.intact(app, folder) {
		t.Fatal("live marker inode replacement accepted")
	}
	a.Name = "other.txt"
	if e := j.reserveGoogle(app, a); e == nil {
		t.Fatal("new attempt accepted with replaced marker")
	}
}
