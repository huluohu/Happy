//go:build linux

package core

import (
	"encoding/json"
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
