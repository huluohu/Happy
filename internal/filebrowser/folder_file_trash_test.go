package filebrowser_test

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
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

// No admitted checkpoint failure may silently publish an answer or replay
// across restart. The operator reloads the verified state then acts on it.
func TestFolderFileTrashRestoreReopensAfterInterruptedPublication(t *testing.T) {
	for _, firstTrash := range []bool{true, false} {
		kind := "restore"
		if firstTrash {
			kind = "trash"
		}
		for _, point := range []ft.Point{ft.PointBeforeRename, ft.PointAfterRename, ft.PointDirectorySync} {
			t.Run(kind+"/"+string(point), func(t *testing.T) {
				owner := access("owner", "epoch", "original")
				binding := fb.FolderBinding{Store: testStoreID, Owner: owner.OwnerID(), Epoch: owner.IdentityEpoch()}
				raw, err := fb.InitialFolderMedia(binding)
				if err != nil {
					t.Fatal(err)
				}
				disk := ft.NewStorage(image(raw), nil)
				folder, err := fb.OpenFolderMedia(disk, binding)
				if err != nil {
					t.Fatal(err)
				}
				defer folder.Close()
				list := func(f *fb.FolderMedia, a fb.Access) fb.FolderListing {
					t.Helper()
					l, e := f.List(a, "root")
					if e != nil {
						t.Fatal(e)
					}
					return l
				}
				request := func(l fb.FolderListing, item fb.Item) fb.FolderFileTrashRequest {
					return fb.FolderFileTrashRequest{Parent: l.Current.ID, FileID: item.ID, FileRevision: item.Revision,
						ParentRevision: l.Current.Revision, Version: l.Version, Generation: l.Generation}
				}
				view := list(folder, owner)
				data := []byte{0, 255, 81}
				item, err := folder.Upload(owner, fb.FolderUploadRequest{Parent: "root", Name: "修复.bin", ParentRevision: view.Current.Revision, Version: view.Version, Generation: view.Generation}, data)
				if err != nil {
					t.Fatal(err)
				}
				if !firstTrash {
					item, err = folder.SetFileTrashed(owner, request(list(folder, owner), item), true)
					if err != nil {
						t.Fatal(err)
					}
				}
				originalView := list(folder, owner)
				original := request(originalView, item)
				_, payloads := disk.Snapshot()
				disk.FailOnce(point, errors.New("synthetic manifest commit interrupted"))
				if actual, e := folder.SetFileTrashed(owner, original, firstTrash); actual != (fb.Item{}) || fb.ErrorCode(e) != "files_storage_uncertain" {
					t.Fatalf("admitted failure returned an outcome: %+v %v", actual, e)
				}
				if _, e := folder.List(owner, "root"); fb.ErrorCode(e) != "files_storage_uncertain" {
					t.Fatalf("uncertain process did not fence observation: %v", e)
				}
				if _, e := folder.SetFileTrashed(owner, original, firstTrash); fb.ErrorCode(e) != "files_storage_uncertain" {
					t.Fatalf("uncertain process replayed operation: %v", e)
				}
				folder.Close()
				retained, _ := disk.Snapshot()
				reopenedDisk := disk.Reopen()
				reopened, err := fb.OpenFolderMedia(reopenedDisk, binding)
				if err != nil {
					t.Fatal(err)
				}
				defer reopened.Close()
				a := access("owner", "epoch", "fresh")
				view = list(reopened, a)
				want := item
				published := point != ft.PointBeforeRename
				if published {
					want.Trashed = firstTrash
					want.Revision++
				}
				wantItems, wantTrash := []fb.Item{want}, []fb.Item(nil)
				if want.Trashed {
					wantItems, wantTrash = nil, []fb.Item{want}
				}
				if !slices.Equal(view.Items, wantItems) || !slices.Equal(view.Trash, wantTrash) {
					t.Fatalf("reopened wrong visibility: items=%+v trash=%+v; expected %+v", view.Items, view.Trash, want)
				}
				afterOpen, reopenedPayloads := reopenedDisk.Snapshot()
				if !reflect.DeepEqual(retained, afterOpen) || !reflect.DeepEqual(payloads, reopenedPayloads) {
					t.Fatal("reopen rewrote the observed manifest or original payloads")
				}
				if published {
					if _, e := reopened.SetFileTrashed(a, original, !firstTrash); fb.ErrorCode(e) != "files_conflict" {
						t.Fatalf("stale pre-restart stamp could reverse visible result: %v", e)
					}
				}
				if want.Trashed {
					if _, e := reopened.ReadFile(a, "root", fb.DownloadRequest{FileID: want.ID, Revision: want.Revision, SHA256: want.SHA256}); e == nil {
						t.Fatal("trashed payload exposed after restart")
					}
					witness := request(view, want)
					want, err = reopened.SetFileTrashed(a, witness, false)
					if err != nil || want.Trashed {
						t.Fatalf("fresh restore: %+v %v", want, err)
					}
					if _, e := reopened.SetFileTrashed(a, witness, false); fb.ErrorCode(e) != "files_conflict" {
						t.Fatalf("restore repeated using stale stamp: %v", e)
					}
				}
				got, e := reopened.ReadFile(a, "root", fb.DownloadRequest{FileID: want.ID, Revision: want.Revision, SHA256: want.SHA256})
				_, finalPayloads := reopenedDisk.Snapshot()
				if e != nil || !bytes.Equal(got, data) || !reflect.DeepEqual(payloads, finalPayloads) {
					t.Fatalf("original payload changed: %x, error %v", got, e)
				}
			})
		}
	}
}
