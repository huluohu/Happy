//go:build linux

package core

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	fb "happy.local/happy/internal/filebrowser"
)

func TestOwnedFolderMountRequiresExactPersistentWritableTarget(t *testing.T) {
	rw := "32 21 8:1 /media /media/user\\040files rw,relatime shared:8 - ext4 /dev/vdb rw,errors=remount-ro\n"
	cases := map[string]string{
		"readonly mount":   strings.Replace(rw, "rw,relatime", "ro,relatime", 1),
		"readonly backing": strings.Replace(rw, "rw,errors", "ro,errors", 1),
		"transient":        strings.Replace(rw, "ext4", "tmpfs", 1),
		"stacked":          rw + rw,
		"parent only":      strings.Replace(rw, "/media/user\\040files", "/media", 1),
		"malformed":        "32 21 8:1 /media /media/user\\040files rw,relatime shared:8 - ext4 /dev/vdb\n",
	}
	const app = "21 1 8:2 / / rw - ext4 /dev/vda rw\n"
	if !ownedFolderWritableMount(strings.NewReader(app+rw), "/srv/happy", "/media/user files") {
		t.Fatal("exact ext4 mount refused")
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if ownedFolderWritableMount(strings.NewReader(app+raw), "/srv/happy", "/media/user files") {
				t.Fatal("unsafe mount accepted")
			}
		})
	}
}

func TestOwnedFolderLegacyRegistrationAndNoUnattachedFallback(t *testing.T) {
	base := fb.FolderBinding{Owner: "owner", Epoch: "epoch", Store: "store"}
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	b, ok := decodeOwnedFolderRegistration(raw)
	if !ok || b.FolderBinding != base || b.MediaRoot != "" {
		t.Fatalf("old registration changed: %+v", b)
	}
	d := t.TempDir()
	state, root := filepath.Join(d, "state"), filepath.Join(d, "files")
	for _, p := range []string{state, root} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if p, err := b.mediaPath(state); err != nil || p != filepath.Join(state, ownedFolderRootName, privateFileRootName) {
		t.Fatalf("old file location changed: %s %v", p, err)
	}
	b.MediaRoot = root
	raw, err = json.Marshal(b)
	got, ok := decodeOwnedFolderRegistration(raw)
	if err != nil || !ok || got != b {
		t.Fatal("mounted registration does not survive encoding")
	}
	if p, err := got.mediaPath(state); err == nil || p != "" {
		t.Fatal("existing ordinary directory became a valid substitute for the missing mount")
	}
}

func TestOwnedFolderMountAdmissionAgreesWithPinnedKernelDescriptor(t *testing.T) {
	dir, e := os.Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer dir.Close()
	id, e := dlnaMountID(dir)
	if e != nil {
		t.Fatal(e)
	}
	if !ownedFolderMountDescriptorMatches(dir, id, ownedFolderMountWritable) {
		t.Fatal("live owned descriptor did not confirm its writable mount")
	}
	if ownedFolderMountDescriptorMatches(dir, id, ownedFolderMountReadOnly) {
		t.Fatal("mount table alone could misclassify live writable media")
	}
	if ownedFolderMountDescriptorMatches(dir, id^1, ownedFolderMountWritable) {
		t.Fatal("a different mount identity was admitted for this descriptor")
	}
	var selected ownedFolderMountIdentity
	const rows = "25 1 8:1 / / rw - ext4 /dev/sda1 rw\n27 25 8:2 / /srv/app rw - ext4 /dev/sdb1 rw\n31 25 8:3 / /media/files rw - ext4 /dev/sdc1 rw\n"
	if got := observeOwnedFolderMount(strings.NewReader(rows), "/srv/app/data", "/media/files", &selected); got != ownedFolderMountWritable || selected.app != 27 || selected.media != 31 {
		t.Fatalf("did not bind deepest app and exact media rows: mode=%v, scope=%+v", got, selected)
	}
}

func TestOwnedFolderMountEnrollmentRejectsUnattachedDirectoryWithoutWrites(t *testing.T) {
	state := localPrivateDir(t)
	local, e := OpenLocalIdentity(filepath.Join(state, "state.json"), nil)
	if e != nil {
		t.Fatal(e)
	}
	defer local.Close()
	userFiles := localPrivateDir(t)
	canary := filepath.Join(userFiles, "existing.txt")
	const content = "original user fixture"
	if e = os.WriteFile(canary, []byte(content), 0600); e != nil {
		t.Fatal(e)
	}
	confirm := false
	e = local.EnrollOwnedFoldersOnMount(t.Context(), filepath.Join(state, "unused-credential"), userFiles, func(LocalFolderEnrollmentPlan) bool {
		confirm = true
		return true
	})
	var refusal *Error
	if !errors.As(e, &refusal) || refusal.Code != "folders_media_mount_unavailable" || confirm {
		t.Fatalf("ordinary directory reached enrollment: confirm=%v error=%v", confirm, e)
	}
	for _, path := range []string{filepath.Join(state, ownedFolderRegistrationName), filepath.Join(state, ownedFolderRootName),
		filepath.Join(userFiles, privateFileRootName)} {
		if _, e = os.Lstat(path); !os.IsNotExist(e) {
			t.Fatalf("refused enrollment wrote storage metadata: %v", e)
		}
	}
	if actual, e := os.ReadFile(canary); e != nil || string(actual) != content {
		t.Fatalf("refused enrollment changed existing bytes: %v", e)
	}
}
