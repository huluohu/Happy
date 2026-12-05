package core

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestFormalContainerInputExact16KiBBoundary(t *testing.T) {
	for _, size := range []int{0, 1, 16384, 16385} {
		t.Run(stringSize(size), func(t *testing.T) {
			dir := localPrivateDir(t)
			path := filepath.Join(dir, "profile.json")
			want := bytes.Repeat([]byte("p"), size)
			if e := os.WriteFile(path, want, 0600); e != nil {
				t.Fatal(e)
			}
			got, e := ReadFormalContainerProfileInput(path)
			if size <= 16384 {
				if e != nil || !bytes.Equal(got, want) {
					t.Fatal("bounded private snapshot rejected", size, e)
				}
			} else if e == nil || got != nil {
				t.Fatal("oversize accepted")
			}
			after, e := os.ReadFile(path)
			if e != nil || !bytes.Equal(after, want) {
				t.Fatal("reader mutated file")
			}
			if _, e := os.Lstat(filepath.Join(dir, "state.json.lock")); !os.IsNotExist(e) {
				t.Fatal("reader took state custody")
			}
		})
	}
}
func stringSize(n int) string {
	if n == 0 {
		return "empty"
	}
	if n == 1 {
		return "one"
	}
	if n == 16384 {
		return "exact"
	}
	return "over"
}
func TestFormalContainerInputReusesPrivateFileGuards(t *testing.T) {
	for _, kind := range []string{"missing", "mode", "symlink", "hardlink", "directory", "parent-mode"} {
		t.Run(kind, func(t *testing.T) {
			dir := localPrivateDir(t)
			path := filepath.Join(dir, "profile.json")
			if kind != "missing" {
				if e := os.WriteFile(path, []byte("private-profile-marker"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			switch kind {
			case "mode":
				if e := os.Chmod(path, 0644); e != nil {
					t.Fatal(e)
				}
			case "symlink":
				alias := filepath.Join(dir, "alias")
				if e := os.Symlink(path, alias); e != nil {
					t.Fatal(e)
				}
				path = alias
			case "hardlink":
				if e := os.Link(path, filepath.Join(dir, "alias")); e != nil {
					t.Fatal(e)
				}
			case "directory":
				path = dir
			case "parent-mode":
				if e := os.Chmod(dir, 0755); e != nil {
					t.Fatal(e)
				}
			}
			got, e := ReadFormalContainerProfileInput(path)
			if e == nil || e.Error() != "formal_container_profile_unavailable" || got != nil {
				t.Fatal("private guard failure or diagnostic leak", e)
			}
		})
	}
}
