package core

import (
	"encoding/json"
	"os"
	"testing"

	fb "happy.local/happy/internal/filebrowser"
)

type folderDeviceInfo struct {
	os.FileInfo
	evidence any
}

func (f folderDeviceInfo) Sys() any { return f.evidence }

func TestOwnedFolderLargeMediaProfileRequiresExplicitMountedEnrollment(t *testing.T) {
	base := fb.FolderBinding{Owner: "owner", Epoch: "epoch", Store: "store"}
	old, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	absent, ok := decodeOwnedFolderRegistration(old)
	if !ok || absent.LargeMediaProfile != "" {
		t.Fatal("legacy registration gained the capability")
	}
	for _, scenario := range []struct {
		name, root, profile string
		valid               bool
	}{
		{"exact explicit", "/media/user-files", ownedFolderLargeMediaV1, true},
		{"legacy mount", "/media/user-files", "", true},
		{"app-disk fallback forbidden", "", ownedFolderLargeMediaV1, false},
		{"unknown profile", "/media/user-files", "mounted-media-v2", false},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			bound := base
			bound.LargeMediaProfile = scenario.profile
			input := ownedFolderRegistration{FolderBinding: bound, MediaRoot: scenario.root}
			wire, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			out, ok := decodeOwnedFolderRegistration(wire)
			if ok != scenario.valid || ok && out != input {
				t.Fatalf("unexpected profile admission: %+v %t", out, ok)
			}
		})
	}
	same, e := os.Stat(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if ownedFolderSeparateDevices(same, same) || ownedFolderSeparateDevices(nil, same) || ownedFolderSeparateDevices(same, nil) {
		t.Fatal("same/unestablished backing devices accepted")
	}
	type device struct{ Dev uint64 }
	trustedApp := folderDeviceInfo{same, &device{Dev: 2}}
	ownedMedia := folderDeviceInfo{same, &device{Dev: 3}}
	noProof := folderDeviceInfo{same, nil}
	if !ownedFolderSeparateDevices(trustedApp, ownedMedia) ||
		ownedFolderSeparateDevices(trustedApp, noProof) ||
		ownedFolderSeparateDevices(trustedApp, folderDeviceInfo{same, &device{Dev: 2}}) {
		t.Fatal("independent backing devices were not checked exactly")
	}

}
