package filebrowser_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

func TestOwnedPersistedNestedMove(t *testing.T) {
	ctx := context.Background()
	raw, err := fb.FolderTestInitial(testStoreID)
	if err != nil {
		t.Fatal(err)
	}
	adapter := ft.NewStorage(image(raw), nil)
	s, err := fb.OpenFolderTestStore(adapter, testStoreID)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	owner := access("owner", "epoch", "confirmed-session")
	a, err := s.CreateOwnedFolderTest(owner, "root", "来源")
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateOwnedFolderTest(owner, "root", "目的")
	if err != nil {
		t.Fatal(err)
	}
	moved, err := s.CreateOwnedFolderTest(owner, a, "Straße")
	if err != nil {
		t.Fatal(err)
	}
	nested, err := s.CreateOwnedFolderTest(owner, moved, "内层")
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("actual bytes inside the persisted nested folder")
	original := publish(t, s, owner, "owned.bin", payload, key(991))
	if err = s.PlaceOwnedFileTest(owner, original.FileID, nested); err != nil {
		t.Fatal(err)
	}
	earlier, _ := adapter.Snapshot()
	// Actual normal current record/stage writes must preserve the typed
	// directory payload byte-for-byte through the shared old engine.
	rootFile := publish(t, s, owner, "ordinary-root.bin", []byte("root bytes"), key(992))
	changes, _ := adapter.Snapshot()
	var prevNamespace, nextNamespace struct {
		Namespace json.RawMessage `json:"namespace"`
	}
	if json.Unmarshal(earlier.Raw, &prevNamespace) != nil || json.Unmarshal(changes.Raw, &nextNamespace) != nil ||
		bytes.Equal(earlier.Raw, changes.Raw) || !bytes.Equal(prevNamespace.Namespace, nextNamespace.Namespace) {
		t.Fatal("ordinary stage/terminal writes did not preserve exact directory payload")
	}
	if rootList, e := s.OwnedFolderListTest(owner, "root"); e != nil || !reflect.DeepEqual(rootList.Files[rootFile.FileID], rootFile.After) {
		t.Fatal("ordinary committed root file missing")
	}

	before, blobsBefore := adapter.Snapshot()
	plan, err := s.PreviewOwnedFolderMoveTest(owner, moved, b)
	if err != nil {
		t.Fatal(err)
	}
	afterPreview, _ := adapter.Snapshot()
	if !reflect.DeepEqual(before, afterPreview) {
		t.Fatal("preview wrote private media")
	}
	after, err := s.ExecuteOwnedFolderMoveTest(owner, plan)
	if err != nil {
		t.Fatal(err)
	}
	actual, blobsAfter := adapter.Snapshot()
	if actual.Identity == before.Identity || !reflect.DeepEqual(blobsBefore, blobsAfter) {
		t.Fatal("move must be persistent metadata only")
	}
	if ins, err := fb.InspectFolderTestStore(ctx, adapter, testStoreID); err != nil || ins.Fingerprint != sha256.Sum256(actual.Raw) || ins.Unresolved != 0 {
		t.Fatalf("wrong terminal inspection: %+v %v", ins, err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	persisted := ft.NewStorage(actual, blobsAfter)
	if h, err := fb.Open(persisted, testStoreID); err == nil {
		h.Close()
		t.Fatal("default moved format opened")
	}
	reopened, err := fb.OpenFolderTestStore(persisted, testStoreID)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	fresh := access("owner", "epoch", "fresh-session")
	left, err := reopened.OwnedFolderListTest(fresh, a)
	if err != nil || len(left.Folders)+len(left.Files) != 0 {
		t.Fatalf("source list not updated: %+v %v", left, err)
	}
	right, err := reopened.OwnedFolderListTest(fresh, b)
	if err != nil || right.Folders[moved] != "Straße" {
		t.Fatalf("target list not updated: %+v %v", right, err)
	}
	kids, err := reopened.OwnedFolderListTest(fresh, moved)
	if err != nil || kids.Folders[nested] != "内层" {
		t.Fatalf("nested child identity changed: %+v %v", kids, err)
	}
	leaf, err := reopened.OwnedFolderListTest(fresh, nested)
	if err != nil || !reflect.DeepEqual(leaf.Files[original.FileID], original.After) {
		t.Fatalf("file identity changed: %+v %v", leaf, err)
	}
	var out bytes.Buffer
	if err = reopened.Download(ctx, fresh, fb.DownloadRequest{FileID: original.FileID, Revision: original.After.Revision, SHA256: original.After.SHA256}, &out); err != nil || !bytes.Equal(out.Bytes(), payload) {
		t.Fatalf("reopened bytes changed: %v", err)
	}
	exact, err := reopened.Receipt(fresh, original.PlanID)
	if err != nil || !reflect.DeepEqual(exact, original) {
		t.Fatal("original file receipt changed")
	}
	result, err := reopened.OwnedFolderReceiptTest(fresh, plan)
	if err != nil || !reflect.DeepEqual(result, after) || result.Status != "committed" {
		t.Fatalf("original folder receipt changed: %+v %v", result, err)
	}
	if _, err = reopened.ExecuteOwnedFolderMoveTest(fresh, plan); err == nil {
		t.Fatal("old approval executed on reopen")
	}
	clash, err := reopened.CreateOwnedFolderTest(fresh, a, "STRASSE")
	if err != nil {
		t.Fatal(err)
	}
	sub, err := reopened.CreateOwnedFolderTest(fresh, clash, "其他")
	if err != nil {
		t.Fatal(err)
	}
	old, bc := persisted.Snapshot()
	if _, err = reopened.PreviewOwnedFolderMoveTest(fresh, moved, a); err == nil {
		t.Fatal("folded collision accepted")
	}
	still, ac := persisted.Snapshot()
	if !reflect.DeepEqual(old, still) || !reflect.DeepEqual(bc, ac) {
		t.Fatal("collision altered authoritative media or blobs")
	}
	children, err := reopened.OwnedFolderListTest(fresh, clash)
	if err != nil || children.Folders[sub] != "其他" {
		t.Fatal("collision removed competing subtree")
	}
}

func TestOwnedPersistedFolderPendingFencesReopen(t *testing.T) {
	ctx := context.Background()
	raw, e := fb.FolderTestInitial(testStoreID)
	if e != nil {
		t.Fatal(e)
	}
	adapter := ft.NewStorage(image(raw), nil)
	s, e := fb.OpenFolderTestStore(adapter, testStoreID)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	a := access("owner", "epoch", "old-session")
	left, e := s.CreateOwnedFolderTest(a, "root", "left")
	if e != nil {
		t.Fatal(e)
	}
	right, e := s.CreateOwnedFolderTest(a, "root", "right")
	if e != nil {
		t.Fatal(e)
	}
	sub, e := s.CreateOwnedFolderTest(a, left, "sub")
	if e != nil {
		t.Fatal(e)
	}
	plan, e := s.PreviewOwnedFolderMoveTest(a, sub, right)
	if e != nil {
		t.Fatal(e)
	}
	stopped := adapter.Pause(ft.PointAfterRename)
	defer stopped.Release()
	execute := make(chan error, 1)
	go func() { _, e := s.ExecuteOwnedFolderMoveTest(a, plan); execute <- e }()
	select {
	case <-stopped.Reached:
	case <-time.After(3 * time.Second):
		t.Fatal("did not reach prepared replacement")
	}
	adapter.FailOnce(ft.PointBeforeRename, errors.New("owned final-write interruption"))
	stopped.Release()
	select {
	case e = <-execute:
		if fb.ErrorCode(e) != "files_storage_uncertain" {
			t.Fatalf("wrong uncertain outcome %v", e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("owned interrupted execute did not finish")
	}
	prepared, blobs := adapter.Snapshot()
	if in, e := fb.InspectFolderTestStore(ctx, adapter, testStoreID); e != nil || in.Unresolved != 1 {
		t.Fatalf("prepared marker not observable: %+v %v", in, e)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	hold := ft.NewStorage(prepared, blobs)
	next, e := fb.OpenFolderTestStore(hold, testStoreID)
	if e != nil {
		t.Fatal(e)
	}
	defer next.Close()
	fresh := access("owner", "epoch", "new-session")
	if blocked, _ := next.AuthorityState(); !blocked {
		t.Fatal("reopened pending media not fenced")
	}
	if list, e := next.OwnedFolderListTest(fresh, left); e == nil || list.Folders != nil || list.Files != nil {
		t.Fatal("prepared exposed a current listing")
	}
	exact, e := next.OwnedFolderReceiptTest(fresh, plan)
	if e != nil || exact.Status != "unknown" {
		t.Fatalf("lost original unresolved receipt %v", e)
	}
	if _, e = next.ExecuteOwnedFolderMoveTest(fresh, plan); e == nil {
		t.Fatal("prepared move replayed")
	}
	after, retained := hold.Snapshot()
	if !reflect.DeepEqual(after, prepared) || !reflect.DeepEqual(blobs, retained) {
		t.Fatal("reopen automatically wrote state")
	}
}

type revokeAtReceiptPublish struct {
	fb.Access
	calls int
}

func (t *revokeAtReceiptPublish) Check() error {
	t.calls++
	if t.calls == 2 {
		t.Access.Close()
	}
	return t.Access.Check()
}

func TestOwnedPreparedFolderProjectionAndReceiptRevocation(t *testing.T) {
	ctx := context.Background()
	raw, e := fb.FolderTestInitial(testStoreID)
	if e != nil {
		t.Fatal(e)
	}
	adapter := ft.NewStorage(image(raw), nil)
	s, e := fb.OpenFolderTestStore(adapter, testStoreID)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	a := access("owner", "epoch", "old-session")
	left, e := s.CreateOwnedFolderTest(a, "root", "left")
	if e != nil {
		t.Fatal(e)
	}
	right, e := s.CreateOwnedFolderTest(a, "root", "right")
	if e != nil {
		t.Fatal(e)
	}
	sub, e := s.CreateOwnedFolderTest(a, left, "sub")
	if e != nil {
		t.Fatal(e)
	}
	file := publish(t, s, a, "file.bin", []byte("unchanged owned file"), key(993))
	plan, e := s.PreviewOwnedFolderMoveTest(a, sub, right)
	if e != nil {
		t.Fatal(e)
	}
	first := adapter.Pause(ft.PointAfterRename)
	defer first.Release()
	executed := make(chan error, 1)
	go func() { _, e := s.ExecuteOwnedFolderMoveTest(a, plan); executed <- e }()
	select {
	case <-first.Reached:
	case <-time.After(3 * time.Second):
		t.Fatal("first write not reached")
	}
	final := adapter.Pause(ft.PointBeforeRename)
	defer final.Release()
	first.Release()
	select {
	case <-final.Reached:
	case <-time.After(3 * time.Second):
		t.Fatal("terminal write not reached")
	}
	t.Run("ordinary reads during prepared", func(t *testing.T) {
		list, e := s.List(a)
		if e != nil || !list.Blocked || list.Observation != "last_verified" || len(list.Items) != 1 {
			t.Fatalf("prepared ordinary projection: %+v %v", list, e)
		}
		if blocked, _ := s.AuthorityState(); !blocked {
			t.Fatal("prepared media reported current")
		}
		req := fb.DownloadRequest{FileID: file.FileID, Revision: file.After.Revision, SHA256: file.After.SHA256}
		if v, e := s.DownloadItem(a, req); e == nil || v != (fb.Item{}) {
			t.Fatal("prepared returned current file metadata")
		}
		if d, e := s.PrepareDownload(ctx, a, req); e == nil {
			d.Close()
			t.Fatal("prepared admitted a file download")
		}
		if v, e := s.ReadStage(a, "s-22222222222222222222222222222222"); fb.ErrorCode(e) != "files_storage_uncertain" || v.ID != "" {
			t.Fatalf("stage read not refused: %v", e)
		}
		if got, e := s.Receipt(a, file.PlanID); e != nil || !reflect.DeepEqual(got, file) {
			t.Fatal("already verified legacy receipt unavailable")
		}
	})
	t.Run("revoked receipt returns no pending evidence", func(t *testing.T) {
		revoke := &revokeAtReceiptPublish{Access: access("owner", "epoch", "revoking-reader")}
		got, e := s.OwnedFolderReceiptTest(revoke, plan)
		if fb.ErrorCode(e) != "files_forbidden" || got != (fb.FolderTestReceipt{}) {
			t.Fatalf("revoked pending evidence: %+v %v", got, e)
		}
	})
	final.Release()
	select {
	case e = <-executed:
		if e != nil {
			t.Fatalf("guard prevented owned terminal CAS: %v", e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("terminal never completed")
	}
	list, e := s.List(a)
	if e != nil || list.Blocked || list.Observation != "current" || len(list.Items) != 1 {
		t.Fatalf("terminal did not return to current: %+v %v", list, e)
	}
	t.Run("revoked receipt returns no terminal evidence", func(t *testing.T) {
		revoke := &revokeAtReceiptPublish{Access: access("owner", "epoch", "revoking-terminal-reader")}
		got, e := s.OwnedFolderReceiptTest(revoke, plan)
		if fb.ErrorCode(e) != "files_forbidden" || got != (fb.FolderTestReceipt{}) {
			t.Fatalf("revoked terminal evidence: %+v %v", got, e)
		}
	})
}
