package filebrowser_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"hash"
	"testing"
	"time"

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

type folderAuthorityReadStorage struct {
	*ft.Storage
	afterRead  func()
	beforeRead func()
}

func (s *folderAuthorityReadStorage) OpenBlob(id fb.BlobID) (fb.BlobReader, error) {
	reader, err := s.Storage.OpenBlob(id)
	if err != nil {
		return nil, err
	}
	return folderAuthorityRead{reader, s}, nil
}

type folderAuthorityRead struct {
	fb.BlobReader
	storage *folderAuthorityReadStorage
}

func (r folderAuthorityRead) Read(p []byte) (int, error) {
	if r.storage.beforeRead != nil {
		r.storage.beforeRead()
	}
	n, e := r.BlobReader.Read(p)
	if n > 0 && r.storage.afterRead != nil {
		after := r.storage.afterRead
		r.storage.afterRead = nil
		after()
	}
	return n, e
}

func TestFolderRangeCannotDeliverAfterPreparedReaderOwnerRevokes(t *testing.T) {
	original := access("owner", "epoch", "prior session")
	defer original.Close()
	binding := fb.FolderBinding{Store: testStoreID, Owner: original.OwnerID(), Epoch: original.IdentityEpoch()}
	raw, err := fb.InitialFolderMedia(binding)
	if err != nil {
		t.Fatal(err)
	}
	storage := &folderAuthorityReadStorage{Storage: ft.NewStorage(image(raw), nil)}
	folder, err := fb.OpenFolderMedia(storage, binding)
	if err != nil {
		t.Fatal(err)
	}
	defer folder.Close()
	root, err := folder.List(original, "root")
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("immutable owned fixture")
	item, err := folder.Upload(original, fb.FolderUploadRequest{
		Parent: "root", Name: "approved.txt", ParentRevision: root.Current.Revision,
		Version: root.Version, Generation: root.Generation,
	}, body)
	if err != nil {
		t.Fatal(err)
	}
	req := fb.DownloadRequest{FileID: item.ID, Revision: item.Revision, SHA256: item.SHA256}
	ready, err := folder.PrepareReadFile(original, "root", req)
	if err != nil {
		t.Fatal(err)
	}
	defer ready.Close()

	// Use the normal authority retirement callback after the owned descriptor
	// returns bytes and before any of those bytes can reach our sink.
	retired := false
	storage.afterRead = func() {
		retired = true
		original.Revoke()
	}
	var stale bytes.Buffer
	const start, end = 2, 9
	n, err := ready.WriteRangeTo(&stale, start, end)
	code := fb.ErrorCode(err)
	if !retired || n != 0 || stale.Len() != 0 || (code != "files_forbidden" && code != "files_expired") {
		t.Fatalf("retired authorization at handoff: retired=%v count=%d delivered=%d error=%v", retired, n, stale.Len(), err)
	}
	if err := ready.Close(); err != nil {
		t.Fatal(err)
	}
	if err := original.Check(); err == nil {
		t.Fatal("previous authority recovered unexpectedly")
	}

	// The denial does not alter the owned roster or make the reviewed bytes
	// unreadable to a freshly admitted session of the same owner.
	fresh := access("owner", "epoch", "fresh session")
	defer fresh.Close()
	view, err := folder.List(fresh, "root")
	if err != nil || len(view.Items) != 1 || view.Items[0] != item {
		t.Fatalf("revocation changed the owned roster: items=%d error=%v", len(view.Items), err)
	}
	next, err := folder.PrepareReadFile(fresh, "root", req)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	var out bytes.Buffer
	n, err = next.WriteRangeTo(&out, start, end)
	if err != nil || n != end-start || !bytes.Equal(out.Bytes(), body[start:end]) {
		t.Fatalf("fresh owner ranged read: count=%d error=%v", n, err)
	}
}

func TestFolderDownloadPreparationCountsVerifiedStorageProgress(t *testing.T) {
	a := access("owner", "epoch", "session")
	defer a.Close()
	binding := fb.FolderBinding{Store: testStoreID, Owner: a.OwnerID(), Epoch: a.IdentityEpoch()}
	raw, err := fb.InitialFolderMedia(binding)
	if err != nil {
		t.Fatal(err)
	}
	storage := &folderAuthorityReadStorage{Storage: ft.NewStorage(image(raw), nil)}
	folder, err := fb.OpenFolderMedia(storage, binding)
	if err != nil {
		t.Fatal(err)
	}
	defer folder.Close()
	root, err := folder.List(a, "root")
	if err != nil {
		t.Fatal(err)
	}
	body := bytes.Repeat([]byte{0, 255, 19, 7}, fb.CopyBufferBytes/2)
	item, err := folder.Upload(a, fb.FolderUploadRequest{
		Parent: "root", Name: "active.bin", ParentRevision: root.Current.Revision,
		Version: root.Version, Generation: root.Generation,
	}, body)
	if err != nil {
		t.Fatal(err)
	}
	reads := 0
	storage.beforeRead = func() {
		reads++
		if reads <= 2 {
			time.Sleep(fb.IdleTimeout/2 + 400*time.Millisecond)
		}
	}
	start := time.Now()
	d, err := folder.PrepareReadFile(a, "root", fb.DownloadRequest{FileID: item.ID, Revision: item.Revision, SHA256: item.SHA256})
	storage.beforeRead = nil
	if err != nil {
		t.Fatalf("active verification hit the idle deadline after %v and %d reads: %v", time.Since(start), reads, err)
	}
	defer d.Close()
	if reads < 2 || time.Since(start) <= fb.IdleTimeout {
		t.Fatalf("did not exercise active reads across the idle deadline: %d reads", reads)
	}
	var out bytes.Buffer
	if n, err := d.WriteTo(&out); err != nil || n != int64(len(body)) || !bytes.Equal(out.Bytes(), body) {
		t.Fatalf("read after verified storage progress: %d, %v", n, err)
	}
}
