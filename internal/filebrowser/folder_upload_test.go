package filebrowser_test

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

func TestEnrolledFolderNativePayloadPlacementAndRecovery(t *testing.T) {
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
	defer f.Close()
	list := func(id string) fb.FolderListing {
		t.Helper()
		v, e := f.List(a, id)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	makeDir := func(parent, name string) fb.FolderRecord {
		t.Helper()
		v := list(parent)
		res, e := f.Create(a, fb.FolderCreateRequest{Parent: parent, Name: name, ParentRevision: v.Current.Revision, Version: v.Version, Generation: v.Generation})
		if e != nil {
			t.Fatal(e)
		}
		return res
	}
	src := makeDir("root", "Pending")
	dst := makeDir("root", "Archive")
	folder := makeDir(src.ID, "合同")
	body := []byte{0, 255, 5, 93, 1}
	spec := func(parent, name string) fb.FolderUploadRequest {
		v := list(parent)
		return fb.FolderUploadRequest{Parent: parent, Name: name, ParentRevision: v.Current.Revision, Version: v.Version, Generation: v.Generation}
	}
	request := spec(folder.ID, "Note.bin")
	stored, e := f.Upload(a, request, body)
	if e != nil || stored.Bytes != int64(len(body)) || stored.SHA256 != fmt.Sprintf("%x", sha256.Sum256(body)) {
		t.Fatalf("upload: %+v %v", stored, e)
	}
	if _, e = f.Upload(a, request, body); e == nil {
		t.Fatal("replayed old placement")
	}
	if _, e = f.Upload(a, spec(folder.ID, "NOTE.BIN"), nil); e == nil {
		t.Fatal("folded collision")
	}
	if _, e = f.Upload(a, spec(dst.ID, "Note.bin"), nil); e != nil {
		t.Fatalf("same name different folder: %v", e)
	}
	srcView := list(src.ID)
	dstView := list(dst.ID)
	branch := list(folder.ID)
	if _, e = f.Move(a, fb.FolderMoveRequest{From: src.ID, To: dst.ID, Folder: folder.ID, FromRevision: srcView.Current.Revision, ToRevision: dstView.Current.Revision, FolderRevision: branch.Current.Revision, Version: branch.Version, Generation: branch.Generation}); e != nil {
		t.Fatal(e)
	}
	disk.FailOnce(ft.PointCreateBlob, errors.New("synthetic missing payload"))
	if _, e = f.Upload(a, spec(folder.ID, "Interrupted"), body); e == nil {
		t.Fatal("success on interrupted write")
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	fresh, e := fb.OpenFolderMedia(disk.Reopen(), b)
	if e != nil {
		t.Fatal(e)
	}
	defer fresh.Close()
	a2 := access("owner", "epoch", "resumed")
	items, e := fresh.Files(a2, folder.ID)
	if e != nil || len(items) != 1 || items[0] != stored {
		t.Fatalf("placement after recovery: %+v %v", items, e)
	}
	after, e := fresh.List(a2, folder.ID)
	if e != nil || after.Current.Parent != dst.ID {
		t.Fatalf("moved folder: %+v %v", after, e)
	}
	req := fb.DownloadRequest{FileID: stored.ID, Revision: stored.Revision, SHA256: stored.SHA256}
	if _, e = fresh.ReadFile(a2, dst.ID, req); e == nil {
		t.Fatal("another folder returned payload")
	}
	got, e := fresh.ReadFile(a2, folder.ID, req)
	if e != nil || !bytes.Equal(got, body) {
		t.Fatalf("readback %v %v", got, e)
	}
}

// A misbehaving medium reports a full successful write, but stores altered bytes.
type alteredFolderStorage struct{ *ft.Storage }
type alteredFolderWriter struct{ fb.BlobWriter }

func (s alteredFolderStorage) CreateBlob(id fb.BlobID) (fb.BlobWriter, error) {
	w, e := s.Storage.CreateBlob(id)
	if e != nil {
		return nil, e
	}
	return alteredFolderWriter{w}, nil
}
func (w alteredFolderWriter) Write(p []byte) (int, error) {
	clone := bytes.Clone(p)
	clone[0] ^= 1
	return w.BlobWriter.Write(clone)
}

func TestEnrolledFolderPayloadMustVerifyBeforeCatalogPublication(t *testing.T) {
	a := access("owner", "epoch", "fresh")
	b := fb.FolderBinding{Store: testStoreID, Owner: a.OwnerID(), Epoch: a.IdentityEpoch()}
	raw, e := fb.InitialFolderMedia(b)
	if e != nil {
		t.Fatal(e)
	}
	disk := ft.NewStorage(image(raw), nil)
	f, e := fb.OpenFolderMedia(alteredFolderStorage{disk}, b)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	v, e := f.List(a, "root")
	if e != nil {
		t.Fatal(e)
	}
	req := fb.FolderUploadRequest{Parent: "root", Name: "upload.bin", ParentRevision: v.Current.Revision, Version: v.Version, Generation: v.Generation}
	if item, err := f.Upload(a, req, []byte{4, 5}); err == nil || item.ID != "" {
		t.Fatalf("corrupt bytes reported published: %+v, %v", item, err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	reopen, err := fb.OpenFolderMedia(disk.Reopen(), b)
	if err != nil {
		t.Fatal(err)
	}
	defer reopen.Close()
	files, err := reopen.Files(a, "root")
	if err != nil || len(files) != 0 {
		t.Fatalf("published corrupt file: %+v %v", files, err)
	}
}
func TestGuardedUploadRevokedDuringStaging(t *testing.T) {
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
	defer f.Close()
	list := func(id string) fb.FolderListing {
		t.Helper()
		v, e := f.List(a, id)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	target := func(name string) fb.FolderUploadRequest {
		l := list("root")
		return fb.FolderUploadRequest{Parent: "root", Name: name, ParentRevision: l.Current.Revision, Version: l.Version, Generation: l.Generation}
	}
	old, err := f.Upload(a, target("retained"), []byte("untouched"))
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("temporary")
	req := target("incoming")
	gate := disk.Pause(ft.PointWriteBlob)
	defer gate.Release()
	revoked := make(chan struct{})
	refused := errors.New("revoked")
	done := make(chan error, 1)
	go func() {
		_, err := f.UploadGuarded(a, req, body, fmt.Sprintf("%x", sha256.Sum256(body)), func(commit func() error) error {
			select {
			case <-revoked:
				return refused
			default:
				return commit()
			}
		})
		done <- err
	}()
	reached(t, gate.Reached)
	close(revoked)
	gate.Release()
	if err := <-done; !errors.Is(err, refused) {
		t.Fatal("guard did not reject:", err)
	}
	l := list("root")
	_, blobs := disk.Snapshot()
	if len(l.Items) != 1 || l.Items[0] != old || len(blobs) != 1 {
		t.Fatal("stage escaped or original changed")
	}
	for _, v := range blobs {
		if string(v) != "untouched" {
			t.Fatal("retained bytes changed")
		}
	}
	if _, e := f.Upload(a, target("incoming"), body); e != nil {
		t.Fatal("abandoned stage blocked future copy", e)
	}
}

type observedFolderFault struct {
	*ft.Storage
	failAt  int
	commits int
}

func (s *observedFolderFault) Commit(previous fb.ImageIdentity, next []byte) (fb.CommitResult, error) {
	s.commits++
	if s.commits == s.failAt {
		s.FailOnce(ft.PointAfterRename, errors.New("synthetic local acknowledgement lost after rename"))
	}
	return s.Storage.Commit(previous, next)
}

func TestObservedFolderUploadRetainsExactTerminalAttempt(t *testing.T) {
	for _, phase := range []string{"reserve", "terminal", "normal", "guarded terminal", "guarded refusal"} {
		t.Run(phase, func(t *testing.T) {
			a := access("owner", "epoch", "session")
			b := fb.FolderBinding{Store: testStoreID, Owner: a.OwnerID(), Epoch: a.IdentityEpoch()}
			raw, err := fb.InitialFolderMedia(b)
			if err != nil {
				t.Fatal(err)
			}
			disk := ft.NewStorage(image(raw), nil)
			mock := &observedFolderFault{Storage: disk}
			f, err := fb.OpenFolderMedia(mock, b)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			before, err := f.List(a, "root")
			if err != nil {
				t.Fatal(err)
			}
			if phase == "reserve" {
				mock.failAt = mock.commits + 1
			}
			if phase == "terminal" || phase == "guarded terminal" {
				mock.failAt = mock.commits + 2
			}
			payload := []byte("owned local bytes")
			if phase == "guarded terminal" {
				payload = nil
			}
			digest := fmt.Sprintf("%x", sha256.Sum256(payload))
			req := fb.FolderUploadRequest{Parent: "root", Name: "candidate.txt", ParentRevision: before.Current.Revision, Version: before.Version, Generation: before.Generation}
			var item, attempt fb.Item
			switch phase {
			case "guarded terminal", "guarded refusal":
				item, attempt, err = f.UploadGuardedObserved(a, req, payload, digest, func(commit func() error) error {
					if phase == "guarded refusal" {
						return errors.New("fixture publication declined")
					}
					return commit()
				})
			default:
				item, attempt, err = f.UploadObserved(a, req, payload, digest)
			}
			switch phase {
			case "guarded refusal":
				if err == nil || item.ID != "" || attempt.ID != "" {
					t.Fatal("refusal was mistaken for terminal publication", item, attempt, err)
				}
				after, err := f.List(a, "root")
				if err != nil || len(after.Items) != 0 {
					t.Fatal("terminal guard no longer blocks local publication", after, err)
				}
			case "normal":
				if err != nil || item.SHA256 != digest || attempt.ID != "" {
					t.Fatal("ordinary receipt changed", item, attempt, err)
				}
			case "reserve":
				if fb.ErrorCode(err) != "files_storage_uncertain" || item.ID != "" || attempt.ID != "" {
					t.Fatal("early reservation was mistaken for terminal publication", item, attempt, err)
				}
			case "terminal", "guarded terminal":
				if fb.ErrorCode(err) != "files_storage_uncertain" || item.ID != "" || attempt.ID == "" || attempt.SHA256 != digest {
					t.Fatal("ambiguous terminal commit lost the exact attempt", item, attempt, err)
				}
				if err = f.Close(); err != nil {
					t.Fatal(err)
				}
				reopened := disk.Reopen()
				defer reopened.Close()
				checksum := fmt.Sprintf("%x", sha1.Sum(payload))
				if phase == "guarded terminal" {
					checksum = ""
				} // Only the already verified exact SHA-256 is needed.
				review := func(v fb.FolderListing) (bool, error) {
					if v.Current.Revision != before.Current.Revision+1 || v.Version != before.Version+1 || v.Generation != before.Generation+2 {
						t.Fatal("terminal write not committed", v)
					}
					return true, nil
				}
				original, err := fb.InspectEnrolledExactImportCandidate(a.Context(), reopened, b, a, "root", checksum, attempt, review)
				if err != nil || len(original.Items) != 1 || original.Items[0] != attempt {
					t.Fatal("durable exact item missing", original, err)
				}
				attempt.ID = "f-11111111111111111111111111111111"
				spoof, err := fb.InspectEnrolledExactImportCandidate(a.Context(), reopened, b, a, "root", checksum, attempt, review)
				if err != nil || len(spoof.Items) != 0 {
					t.Fatal("same-name, same-bytes different commit returned", spoof, err)
				}
			}
		})
	}
}
