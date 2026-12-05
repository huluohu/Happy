package filebrowser_test

import (
	"bytes"
	"io"
	"testing"

	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

type boundedFolderReader struct {
	*bytes.Reader
	t *testing.T
}

func (r boundedFolderReader) Read(p []byte) (int, error) {
	if len(p) > fb.CopyBufferBytes {
		r.t.Fatalf("requested %d byte buffer", len(p))
	}
	return r.Reader.Read(p)
}

func TestFolderStreamBiggerThanFourMiBAndInterruptedBody(t *testing.T) {
	a := access("owner", "epoch", "session")
	binding := fb.FolderBinding{Store: testStoreID, Owner: a.OwnerID(), Epoch: a.IdentityEpoch()}
	initial, err := fb.InitialFolderMedia(binding)
	if err != nil {
		t.Fatal(err)
	}
	disk := ft.NewStorage(image(initial), nil)
	f, err := fb.OpenFolderMedia(disk, binding)
	if err != nil {
		t.Fatal(err)
	}
	listing := func() fb.FolderListing {
		t.Helper()
		l, e := f.List(a, "root")
		if e != nil {
			t.Fatal(e)
		}
		return l
	}
	req := func() fb.FolderUploadRequest {
		l := listing()
		return fb.FolderUploadRequest{Parent: "root", Name: "资料.bin", ParentRevision: l.Current.Revision, Version: l.Version, Generation: l.Generation}
	}
	payload := bytes.Repeat([]byte{0, 0x80, 0xff, 0x3}, 4*1024*1024)
	if _, e := f.UploadStream(a, req(), io.NopCloser(bytes.NewReader(payload[:1000])), int64(len(payload))); fb.ErrorCode(e) != "files_size" {
		t.Fatalf("short upload: %v", e)
	}
	if l := listing(); len(l.Items) != 0 {
		t.Fatalf("published partial file: %+v", l)
	}
	if _, e := f.UploadStream(a, req(), io.NopCloser(bytes.NewReader(payload)), int64(len(payload)-1)); fb.ErrorCode(e) != "files_size" {
		t.Fatalf("overlong upload: %v", e)
	}
	if l := listing(); len(l.Items) != 0 {
		t.Fatalf("published oversized file: %+v", l)
	}
	file, e := f.UploadStream(a, req(), io.NopCloser(boundedFolderReader{bytes.NewReader(payload), t}), int64(len(payload)))
	if e != nil {
		t.Fatal(e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	f, e = fb.OpenFolderMedia(disk.Reopen(), binding)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if l := listing(); len(l.Items) != 1 || l.Items[0] != file {
		t.Fatalf("expected one completed file: %+v", l)
	}
	got, e := f.ReadFile(a, "root", fb.DownloadRequest{FileID: file.ID, Revision: file.Revision, SHA256: file.SHA256})
	if e != nil || !bytes.Equal(got, payload) {
		t.Fatalf("read after restart: %d bytes: %v", len(got), e)
	}
}
