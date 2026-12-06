package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBaiduComposeFingerprintKeepsVolumeIdentity(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("fingerprint requires unprivileged service UID")
	}
	root := t.TempDir()
	first, copy := filepath.Join(root, "first"), filepath.Join(root, "copy")
	for _, d := range []string{first, copy} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "same"), []byte("identical fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	a, err := baiduComposeDataFingerprint(first)
	if err != nil || len(a) != 64 {
		t.Fatal("original fingerprint unavailable", err)
	}
	b, err := baiduComposeDataFingerprint(copy)
	if err != nil || a == b {
		t.Fatal("copied volume reused original fingerprint", err)
	}
	if err := os.Symlink(first, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := baiduComposeDataFingerprint(filepath.Join(root, "link")); err == nil {
		t.Fatal("aliased fingerprint allowed")
	}
}
