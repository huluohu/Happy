//go:build linux

package main

import (
	"bytes"
	filesystem "github.com/go-filesystems/interface"
	"os"
	"path/filepath"
	"testing"
)

func TestSMBManagedFolderPersistsOrdinaryNestedFiles(t *testing.T) {
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	f, e := openSMBManagedFolder(d)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if e = f.MkDir("/团队 文件", 0700); e != nil {
		t.Fatal(e)
	}
	if e = f.WriteFile("/团队 文件/Report.bin", []byte("abcdef"), 0600); e != nil {
		t.Fatal(e)
	}
	var h filesystem.File
	h, e = f.OpenFile("/团队 文件/report.BIN")
	if e != nil {
		t.Fatal(e)
	}
	w := h.(filesystem.WritableFile)
	if n, e := w.WriteAt([]byte("Y"), 1); e != nil || n != 1 {
		t.Fatal(n, e)
	}
	if e = w.Sync(); e != nil {
		t.Fatal(e)
	}
	h.Close()
	if e = f.Rename("/团队 文件/Report.bin", "/团队 文件/正式文件.bin"); e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(d, "团队 文件", "正式文件.bin")
	want := []byte("aYcdef")
	if b, e := os.ReadFile(p); e != nil || !bytes.Equal(b, want) {
		t.Fatal("expected ordinary disk contents", e)
	}
	f.Close()
	f, e = openSMBManagedFolder(d)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if b, e := f.ReadFile("/团队 文件/正式文件.bin"); e != nil || !bytes.Equal(b, want) {
		t.Fatal("cold readback", e)
	}
	if e = f.DeleteFile("/团队 文件/正式文件.bin"); e != nil {
		t.Fatal(e)
	}
	if e = f.DeleteDir("/团队 文件"); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(p); !os.IsNotExist(e) {
		t.Fatal("authorized delete not on disk", e)
	}
}

func TestSMBManagedFolderKeepsPrivatePolicyAndDestinationBytes(t *testing.T) {
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	f, e := openSMBManagedFolder(d)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	put := func(n, v string, mode os.FileMode) {
		t.Helper()
		if e = os.WriteFile(filepath.Join(d, n), []byte(v), mode); e != nil {
			t.Fatal(e)
		}
	}
	put("Original.bin", "original", 0600)
	put("Target.bin", "keep", 0600)
	put("NotPrivate.bin", "outside-policy", 0644)
	if e = f.Rename("/Original.bin", "/target.bin"); e == nil {
		t.Fatal("rename unexpectedly replaced the existing destination")
	}
	if b, e := os.ReadFile(filepath.Join(d, "Target.bin")); e != nil || string(b) != "keep" {
		t.Fatal("blocked rename changed destination", e)
	}
	if _, e = f.ReadFile("/NotPrivate.bin"); e == nil {
		t.Fatal("nonprivate file admitted")
	}
	if _, e = f.OpenFile("/NotPrivate.bin"); e == nil {
		t.Fatal("nonprivate file admitted to streaming backend")
	}
	list, e := f.ListDir("/")
	if e != nil {
		t.Fatal(e)
	}
	for _, row := range list {
		if row.Name() == "NotPrivate.bin" {
			t.Fatal("nonprivate filename surfaced")
		}
	}
	h, e := f.OpenFile("/Original.bin")
	if e != nil {
		t.Fatal(e)
	}
	w := h.(filesystem.WritableFile)
	if err := w.Truncate(smbManagedFolderFileLimit + 1); err == nil {
		t.Fatal("file limit exceeded")
	}
	if n, e := w.WriteAt([]byte("x"), smbManagedFolderFileLimit); e == nil || n != 0 {
		t.Fatal("oversize offset mutated the file")
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	if n, e := w.WriteAt([]byte("x"), 0); e == nil || n != 0 {
		t.Fatal("retired workspace accepted a write")
	}
	h.Close()
	if b, e := os.ReadFile(filepath.Join(d, "Original.bin")); e != nil || string(b) != "original" {
		t.Fatal("refused actions changed original", e)
	}
}

func TestSMBManagedFolderMovesOnlySubtreesThatFitAtDestination(t *testing.T) {
	d := t.TempDir()
	if err := os.Chmod(d, 0700); err != nil {
		t.Fatal(err)
	}
	f, err := openSMBManagedFolder(d)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	for _, name := range []string{"/Inbox", "/Inbox/Child", "/Inbox/Child/Grand", "/Archive", "/Depth", "/Depth/B", "/Depth/B/C", "/Depth/B/C/D", "/Depth/B/C/D/E", "/Depth/B/C/D/E/F", "/Depth/B/C/D/E/F/G", "/Archive/Occupied"} {
		if err = f.MkDir(name, 0700); err != nil {
			t.Fatal(name, err)
		}
	}
	want := []byte("exact nested signed-workspace file")
	if err = f.WriteFile("/Inbox/Child/Grand/Report.bin", want, 0600); err != nil {
		t.Fatal(err)
	}
	if err = f.WriteFile("/Archive/Occupied/preserved.bin", []byte("existing destination"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, to := range []string{"/Depth/B/C/D/E/F/G/Inbox", "/Archive/occupied", "/Inbox/Child/cycle"} {
		if err = f.Rename("/Inbox", to); err == nil {
			t.Fatalf("invalid folder move accepted: %s", to)
		}
	}
	verify := func(fs *smbManagedFolder, path string, want []byte) {
		t.Helper()
		got, err := fs.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s was changed: %q %v", path, got, err)
		}
	}
	verify(f, "/Archive/Occupied/preserved.bin", []byte("existing destination"))
	verify(f, "/Inbox/Child/Grand/Report.bin", want)
	if err = f.Rename("/Inbox", "/Archive/Inbox"); err != nil {
		t.Fatal("valid deeper directory move refused", err)
	}
	if _, err := os.Stat(filepath.Join(d, "Inbox")); !os.IsNotExist(err) {
		t.Fatal("old path still exists", err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	f, err = openSMBManagedFolder(d)
	if err != nil {
		t.Fatal(err)
	}
	verify(f, "/Archive/Inbox/Child/Grand/Report.bin", want)
	verify(f, "/Archive/Occupied/preserved.bin", []byte("existing destination"))
}
