package filebrowser_test

import (
	"bytes"
	"testing"

	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

func TestFolderFileTrashRestorePersistsAndRetainsBytes(t *testing.T) {
	a := access("owner", "epoch", "session")
	b := fb.FolderBinding{Store: testStoreID, Owner: a.OwnerID(), Epoch: a.IdentityEpoch()}
	raw, err := fb.InitialFolderMedia(b)
	if err != nil {
		t.Fatal(err)
	}
	disk := ft.NewStorage(image(raw), nil)
	f, err := fb.OpenFolderMedia(disk, b)
	if err != nil {
		t.Fatal(err)
	}
	list := func() fb.FolderListing {
		t.Helper()
		l, err := f.List(a, "root")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	upload := func(name string) (fb.Item, error) {
		l := list()
		return f.Upload(a, fb.FolderUploadRequest{Parent: "root", Name: name, ParentRevision: l.Current.Revision, Version: l.Version, Generation: l.Generation}, []byte{0, 255, 81})
	}
	item, err := upload("合同.bin")
	if err != nil {
		t.Fatal(err)
	}
	request := func(rev uint64) fb.FolderFileTrashRequest {
		l := list()
		return fb.FolderFileTrashRequest{Parent: "root", FileID: item.ID, FileRevision: rev, ParentRevision: l.Current.Revision, Version: l.Version, Generation: l.Generation}
	}
	req := request(item.Revision)
	trashed, err := f.SetFileTrashed(a, req, true)
	if err != nil || !trashed.Trashed || trashed.Revision != item.Revision+1 {
		t.Fatalf("trash %+v: %v", trashed, err)
	}
	if _, err := f.SetFileTrashed(a, req, false); err == nil {
		t.Fatal("old version restored file")
	}
	if l := list(); len(l.Items) != 0 || len(l.Trash) != 1 || l.Trash[0] != trashed {
		t.Fatalf("unexpected listing %+v", l)
	}
	if _, err := f.ReadFile(a, "root", fb.DownloadRequest{FileID: trashed.ID, Revision: trashed.Revision, SHA256: trashed.SHA256}); err == nil {
		t.Fatal("trashed file read")
	}
	if _, err := upload("合同.BIN"); err == nil {
		t.Fatal("trashed name was not reserved")
	}
	f.Close()
	f, err = fb.OpenFolderMedia(disk.Reopen(), b)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if l := list(); len(l.Items) != 0 || len(l.Trash) != 1 || l.Trash[0] != trashed {
		t.Fatalf("unexpected reopened listing %+v", l)
	}
	restored, err := f.SetFileTrashed(a, request(trashed.Revision), false)
	if err != nil || restored.Trashed || restored.Revision != trashed.Revision+1 || restored.SHA256 != item.SHA256 {
		t.Fatalf("restore %+v: %v", restored, err)
	}
	if l := list(); len(l.Items) != 1 || l.Items[0] != restored || len(l.Trash) != 0 {
		t.Fatalf("unexpected restored listing %+v", l)
	}
	got, err := f.ReadFile(a, "root", fb.DownloadRequest{FileID: restored.ID, Revision: restored.Revision, SHA256: restored.SHA256})
	if err != nil || !bytes.Equal(got, []byte{0, 255, 81}) {
		t.Fatalf("restored download %x: %v", got, err)
	}
}
