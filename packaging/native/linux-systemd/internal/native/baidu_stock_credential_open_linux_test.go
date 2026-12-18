package native

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestBaiduStockCredentialLeafOwnDescriptorSurvivesDirectoryRename(t *testing.T) {
	if os.Geteuid() == 0 || os.Getegid() == 0 {
		t.Skip("the exact fallback requires a dedicated non-root fixture owner")
	}
	base := t.TempDir()
	dirpath := filepath.Join(base, "original")
	if err := os.Mkdir(dirpath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirpath, baiduProfileLeaf), []byte("original owned fixture"), 0400); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(dirpath)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	held, err := openBaiduFDAt(dir, baiduProfileLeaf, baiduLinuxOPath|syscall.O_NOFOLLOW)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	orig, ok := inspectBaiduCredentialLeaf(held, uint32(os.Geteuid()), uint32(os.Getegid()), 8192)
	if !ok {
		t.Fatal("owned fixed leaf metadata refused")
	}
	if err := os.Rename(dirpath, filepath.Join(base, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dirpath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirpath, baiduProfileLeaf), []byte("different fixture"), 0400); err != nil {
		t.Fatal(err)
	}
	// This isolates the kernel primitive, not stock credential/pin admission.
	reader, err := readOpenBaiduCredentialLeaf(held, orig)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var buf [22]byte
	n, err := reader.ReadAt(buf[:], 0)
	if n != len(buf) || err != nil || string(buf[:]) != "original owned fixture" {
		t.Fatalf("reopened wrong object: bytes=%d err=%v", n, err)
	}
}

func TestBaiduStockCredentialLeafRejectsUnsafeMetadataBeforeReadableOpen(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "fifo", "directory", "wrong mode", "empty", "oversize", "wrong actor"} {
		t.Run(kind, func(t *testing.T) {
			p := t.TempDir()
			dir, err := os.Open(p)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			name, other := filepath.Join(p, baiduAppKeyLeaf), filepath.Join(p, "not-approved")
			uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
			switch kind {
			case "symlink", "hardlink":
				if err = os.WriteFile(other, []byte("fixture"), 0400); err != nil {
					t.Fatal(err)
				}
				if kind == "symlink" {
					err = os.Symlink(other, name)
				} else {
					err = os.Link(other, name)
				}
			case "fifo":
				err = syscall.Mkfifo(name, 0400)
			case "directory":
				err = os.Mkdir(name, 0700)
			case "wrong mode":
				err = os.WriteFile(name, []byte("fixture"), 0600)
			case "empty":
				err = os.WriteFile(name, nil, 0400)
			case "oversize":
				err = os.WriteFile(name, make([]byte, 4097), 0400)
			case "wrong actor":
				err = os.WriteFile(name, []byte("fixture"), 0400)
				uid++
			}
			if err != nil {
				t.Fatal(err)
			}
			held, err := openBaiduFDAt(dir, baiduAppKeyLeaf, baiduLinuxOPath|syscall.O_NOFOLLOW)
			if err != nil {
				t.Fatal(err)
			}
			defer held.Close()
			if _, ok := inspectBaiduCredentialLeaf(held, uid, gid, 4096); ok {
				t.Fatal("unsafe candidate passed metadata fence")
			}
		})
	}
}

func TestBaiduStockCredentialLeafRejectsWritableOrNoPinBeforeOpeningLeaves(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	p, ro, ok := observeBaiduCredentialDir(dir)
	if !ok || ro {
		t.Fatal("fixture needs a writable owned directory")
	}
	for _, pin := range []baiduCredentialDirPin{p, {}} {
		a, b, err := openBaiduFixedCredentialLeaves(dir, pin, uint32(os.Geteuid()), uint32(os.Getegid()))
		if a != nil || b != nil || !errors.Is(err, errBaiduUnitRefused) {
			t.Fatal("invalid directory acquired readable leaves")
		}
	}
}
