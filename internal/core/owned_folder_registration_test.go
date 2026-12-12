package core

import (
	"encoding/json"
	"os"
	"path/filepath"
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

func TestRequireNativeFolderEnrollmentRootIsReadOnly(t *testing.T) {
	directory := localPrivateDir(t)
	expected := "/mnt/happy-user-files"
	manifest := filepath.Join(directory, ownedFolderRegistrationName)
	outcome := func(root string) string {
		e := RequireNativeFolderEnrollmentRoot(directory, root)
		if e == nil {
			return ""
		}
		return e.Error()
	}
	if got := outcome(expected); got != "enrolled_folder_mount_registration_missing" {
		t.Fatalf("missing enrollment got %q", got)
	}
	if _, err := os.Lstat(manifest); !os.IsNotExist(err) {
		t.Fatal("the startup check created enrollment", err)
	}
	base := fb.FolderBinding{Owner: "owner", Epoch: "epoch", Store: "store"}
	for _, scenario := range []struct {
		name, root, profile, message string
	}{
		{"split", expected, ownedFolderLargeMediaV1, ""},
		{"same path older explicit mount", expected, "", ""},
		{"different registered media", "/mnt/previous-disk", "", "enrolled_folder_mount_registration_mismatch"},
		{"app disk only", "", "", "enrolled_folder_mount_registration_mismatch"},
		{"alias is not the approved path", expected + "/.", "", "enrolled_folder_mount_registration_mismatch"},
		{"unknown format", expected, "mounted-media-v2", "enrolled_folder_mount_registration_unavailable"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			binding := base
			binding.LargeMediaProfile = scenario.profile
			wire, err := json.Marshal(ownedFolderRegistration{FolderBinding: binding, MediaRoot: scenario.root})
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(manifest, wire, 0600); err != nil {
				t.Fatal(err)
			}
			if got := outcome(expected); got != scenario.message {
				t.Fatalf("got %q; want %q", got, scenario.message)
			}
			after, e := os.ReadFile(manifest)
			if e != nil || string(after) != string(wire) {
				t.Fatal("startup changed registration", e)
			}
		})
	}
	if got := outcome(expected + "/."); got != "invalid_enrolled_folder_mount_requirement" {
		t.Fatalf("noncanonical requested mount got %q", got)
	}
	if e := os.Remove(manifest); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(filepath.Join(directory, "unrelated"), manifest); e != nil {
		t.Fatal(e)
	}
	if got := outcome(expected); got != "enrolled_folder_mount_registration_unavailable" {
		t.Fatalf("unsafe registration got %q", got)
	}
}
