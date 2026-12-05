package filebrowser_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"hash"
	"testing"

	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

type folderHashSink struct {
	t    *testing.T
	h    hash.Hash
	fail bool
}

func (w folderHashSink) Write(p []byte) (int, error) {
	w.t.Helper()
	if len(p) > fb.CopyBufferBytes {
		w.t.Fatalf("unexpected %d byte write", len(p))
	}
	if w.fail {
		return 0, errors.New("synthetic disconnected writer")
	}
	return w.h.Write(p)
}

func TestFolderPreparedDownloadStreamsBoundedAndReleasesOnDisconnect(t *testing.T) {
	a := access("owner", "epoch", "session")
	b := fb.FolderBinding{Store: testStoreID, Owner: a.OwnerID(), Epoch: a.IdentityEpoch()}
	raw, e := fb.InitialFolderMedia(b)
	if e != nil {
		t.Fatal(e)
	}
	f, e := fb.OpenFolderMedia(ft.NewStorage(image(raw), nil), b)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	root, e := f.List(a, "root")
	if e != nil {
		t.Fatal(e)
	}
	body := bytes.Repeat([]byte{0, 255, 19, 7}, 128*1024)
	item, e := f.Upload(a, fb.FolderUploadRequest{Parent: "root", Name: "样本.bin", ParentRevision: root.Current.Revision, Version: root.Version, Generation: root.Generation}, body)
	if e != nil {
		t.Fatal(e)
	}
	request := fb.DownloadRequest{FileID: item.ID, Revision: item.Revision, SHA256: item.SHA256}
	part, err := f.PrepareReadFile(a, "root", request)
	if err != nil {
		t.Fatal(err)
	}
	witness := sha256.New()
	const start, end = 1234, 100007
	n, err := part.WriteRangeTo(folderHashSink{t, witness, false}, start, end)
	sum := sha256.Sum256(body[start:end])
	if err != nil || n != end-start || !bytes.Equal(witness.Sum(nil), sum[:]) {
		t.Fatalf("bounded section: %d %v", n, err)
	}
	if err = part.Close(); err != nil {
		t.Fatal(err)
	}

	if _, e = f.PrepareReadFile(a, "d-11111111111111111111111111111111", request); fb.ErrorCode(e) != "files_not_found" {
		t.Fatalf("wrong parent: %v", e)
	}
	for _, bad := range []bool{true, true, true, false} {
		d, e := f.PrepareReadFile(a, "root", request)
		if e != nil {
			t.Fatal(e)
		}
		if d.Item() != item {
			t.Fatalf("download metadata: %+v", d.Item())
		}
		h := sha256.New()
		n, e := d.WriteTo(folderHashSink{t, h, bad})
		ce := d.Close()
		if ce != nil {
			t.Fatal(ce)
		}
		if bad {
			if e == nil || n != 0 {
				t.Fatalf("disconnected sink: %d %v", n, e)
			}
		} else {
			expected := sha256.Sum256(body)
			if e != nil || n != int64(len(body)) || !bytes.Equal(h.Sum(nil), expected[:]) {
				t.Fatalf("digest/length: %d %v", n, e)
			}
		}
	}
}
