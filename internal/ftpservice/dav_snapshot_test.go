package ftpservice

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"testing"
)

func TestFTPSDAVSnapshotPresentsOnlyExactFlatReadOnlyFiles(t *testing.T) {
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	f, err := z.CreateHeader(&zip.FileHeader{Name: "files/审计 Q4.bin", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	const payload = "\x00\xffproof"
	io.WriteString(f, payload)
	m, err := z.CreateHeader(&zip.FileHeader{Name: "manifest.json", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(m, `{}`)
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	share, err := NewDAVSnapshotResources("owned", "reader", buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = share.Begin(t.Context(), "reader", true); !os.IsPermission(err) {
		t.Fatal("write tx", err)
	}
	if _, err = share.Begin(t.Context(), "another-reader", false); !os.IsPermission(err) {
		t.Fatal("cross account", err)
	}
	tx, err := share.Begin(t.Context(), "reader", false)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, n := range []string{"/manifest.json", "/directory/审计 Q4.bin", "/../审计 Q4.bin"} {
		if _, err = tx.FileSystem().OpenFile(t.Context(), n, os.O_RDONLY, 0); err == nil {
			t.Fatal("outside share", n)
		}
	}
	root, err := tx.FileSystem().OpenFile(t.Context(), "/", os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	files, err := root.Readdir(0)
	root.Close()
	if err != nil || len(files) != 1 || files[0].Name() != "审计 Q4.bin" || files[0].Size() != int64(len(payload)) {
		t.Fatal(files, err)
	}
	exact, err := tx.FileSystem().OpenFile(t.Context(), "/审计 Q4.bin", os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer exact.Close()
	raw, err := io.ReadAll(exact)
	if err != nil || string(raw) != payload {
		t.Fatal(raw, err)
	}
}
