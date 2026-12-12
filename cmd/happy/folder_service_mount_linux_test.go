//go:build linux

package main

import (
	"flag"
	"os"
	"path/filepath"
	"testing"
)

func TestNativeServiceFolderMountAdmission(t *testing.T) {
	const required = "--require-enrolled-media-root=/mnt/happy-user-files"
	const invalid = "invalid_enrolled_folder_mount_requirement"
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	manifest := filepath.Join(dir, "file-folders-enrolled-v1.json")
	check := func(want string, args ...string) {
		t.Helper()
		fs := flag.NewFlagSet("happy", flag.ContinueOnError)
		requirement := registerServiceFolderMount(fs)
		data := fs.String("data", "data", "")
		for _, name := range []string{"listen", "password-policy", "management-origin", "management-tls-input", "identity-action", "identity-input", "container-bind", "container-management-network", "recovery-inspect"} {
			fs.String(name, "", "")
		}
		fs.Bool("management-trust-ca", false, "")
		argv := []string{"--data", dir, "--listen", "127.0.0.1:16666", "--password-policy", dir + "/password-policy.json"}
		if e := fs.Parse(append(argv, args...)); e != nil {
			t.Fatal(e)
		}
		e := requirement.check(fs, *data)
		if (e == nil) != (want == "") || e != nil && e.Error() != want {
			t.Fatalf("mount admission: got %v, want %q", e, want)
		}
	}
	check("") // Single-disk startup must not need any folder registration.
	check("enrolled_folder_mount_registration_missing", required)
	check(invalid, required, required)
	check(invalid, "--require-enrolled-media-root=")
	check(invalid, required, "extra")
	for _, option := range []string{"--recovery-inspect=", "--identity-action=initialize", "--identity-input=", "--container-bind=", "--container-management-network="} {
		check(invalid, required, option)
	}
	if files, e := os.ReadDir(dir); e != nil || len(files) != 0 {
		t.Fatal("startup gate changed private state", e)
	}
	const approved = `{"store":"store","owner":"owner","epoch":"epoch","largeMediaProfile":"mounted-media-v1","mediaRoot":"/mnt/happy-user-files"}`
	if e := os.WriteFile(manifest, []byte(approved), 0600); e != nil {
		t.Fatal(e)
	}
	check("", required)
	check("", "--management-origin", "https://127.0.0.1:16666", "--management-tls-input", dir+"/management-tls.json", "--management-trust-ca", required)
	check("enrolled_folder_mount_registration_mismatch", "--require-enrolled-media-root=/mnt/other")
	if after, e := os.ReadFile(manifest); e != nil || string(after) != approved {
		t.Fatal("startup gate changed registration", e)
	}
}
