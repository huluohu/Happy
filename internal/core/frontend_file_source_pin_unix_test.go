//go:build linux || darwin

package core

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFrontendFileSourcePinUsesStableDirectoryIdentity(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "source")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	pin := func(p string) frontendFileSourcePin {
		r, err := os.OpenRoot(p)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		info, err := r.Stat(".")
		if err != nil {
			t.Fatal(err)
		}
		return frontendFileSourcePinOf(info.Sys())
	}
	first := pin(path)
	if first.Inode == 0 || first != pin(path) {
		t.Fatal("unstable source directory identity")
	}
	if err := os.Rename(path, path+"-old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	second := pin(path)
	if second.Device != first.Device || second.Inode == 0 || second == first {
		t.Fatal("replacement directory retained the prior source identity")
	}
}
