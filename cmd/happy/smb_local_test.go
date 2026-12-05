package main

import (
	"errors"
	"os"
	"testing"
)

func TestSMBLocalSnapshotRejectsPathsAndEveryWrite(t *testing.T) {
	f := &smbLocalSnapshot{name: "known.bin", data: []byte("original")}
	for _, path := range []string{"/../known.bin", "//known.bin", "known.bin", "/anything-else"} {
		if _, e := f.ReadFile(path); !errors.Is(e, os.ErrNotExist) {
			t.Fatalf("unexpected path accepted: %s", path)
		}
	}
	content, e := f.ReadFile("/known.bin")
	if e != nil || string(content) != "original" {
		t.Fatal(e)
	}
	content[0] = 0
	if data, e := f.ReadFile("/known.bin"); e != nil || string(data) != "original" {
		t.Fatal("read caller mutated snapshot")
	}
	for _, e := range []error{f.WriteFile("/known.bin", nil, 0600), f.MkDir("/another", 0700), f.DeleteDir("/"), f.DeleteFile("/known.bin"), f.Rename("/known.bin", "/other")} {
		if !errors.Is(e, os.ErrPermission) {
			t.Fatalf("mutating operation not denied: %v", e)
		}
	}
}
