package filebrowser_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

func TestOwnedFolderMediaRoundTripDoesNotConvertLegacy(t *testing.T) {
	a := access("owner", "epoch", "session")
	b := fb.FolderBinding{Store: testStoreID, Owner: a.OwnerID(), Epoch: a.IdentityEpoch()}
	raw, err := fb.InitialFolderMedia(b)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(raw, initial(t)) {
		t.Fatal("new media uses old identical image")
	}
	legacy := ft.NewStorage(image(initial(t)), nil)
	if s, e := fb.OpenFolderMedia(legacy, b); e == nil {
		s.Close()
		t.Fatal("legacy unexpectedly treated as folder-capable")
	}
	if got, e := legacy.Load(); e != nil || !bytes.Equal(got.Raw, initial(t)) {
		t.Fatal("legacy bytes changed")
	}
	legacy.Close()
	m := ft.NewStorage(image(raw), nil)
	if s, e := fb.Open(m, testStoreID); e == nil {
		s.Close()
		t.Fatal("legacy parser treated folder media as a flat store")
	}
	m.Close()
}

func TestOwnedFolderCreateIsRevisionBoundAndSurvivesReopen(t *testing.T) {
	a := access("owner", "epoch", "session")
	b := fb.FolderBinding{Store: testStoreID, Owner: a.OwnerID(), Epoch: a.IdentityEpoch()}
	raw, err := fb.InitialFolderMedia(b)
	if err != nil {
		t.Fatal(err)
	}
	disk := ft.NewStorage(image(raw), nil)
	s, err := fb.OpenFolderMedia(disk, b)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	root, err := s.List(a, "root")
	if err != nil || len(root.Children) != 0 || root.Current.ID != "root" {
		t.Fatalf("root=%+v err=%v", root, err)
	}
	projects, err := s.Create(a, fb.FolderCreateRequest{Parent: "root", Name: "Projects", ParentRevision: root.Current.Revision, Version: root.Version, Generation: root.Generation})
	if err != nil {
		t.Fatal(err)
	}
	stale := fb.FolderCreateRequest{Parent: "root", Name: "Stale", ParentRevision: root.Current.Revision, Version: root.Version, Generation: root.Generation}
	if _, err := s.Create(a, stale); err == nil {
		t.Fatal("accepted stale create")
	}
	root, err = s.List(a, "root")
	if err != nil || len(root.Children) != 1 || root.Children[0] != projects {
		t.Fatalf("root=%+v err=%v", root, err)
	}
	if _, err := s.Create(a, fb.FolderCreateRequest{Parent: "root", Name: "PROJECTS", ParentRevision: root.Current.Revision, Version: root.Version, Generation: root.Generation}); err == nil {
		t.Fatal("accepted folded sibling collision")
	}
	child, err := s.List(a, projects.ID)
	if err != nil || child.Current.Parent != "root" {
		t.Fatalf("child=%+v err=%v", child, err)
	}
	invoices, err := s.Create(a, fb.FolderCreateRequest{Parent: projects.ID, Name: "Invoices", ParentRevision: child.Current.Revision, Version: child.Version, Generation: child.Generation})
	if err != nil {
		t.Fatal(err)
	}
	after, err := disk.Load()
	if err != nil {
		t.Fatal(err)
	}
	other := access("other", "epoch", "session")
	if v, e := s.List(other, "root"); e == nil || len(v.Children) != 0 {
		t.Fatal("folder leaked across owner")
	}
	if _, err := s.Create(other, fb.FolderCreateRequest{Parent: projects.ID, Name: "Alien", ParentRevision: child.Current.Revision + 1, Version: child.Version + 1, Generation: child.Generation + 1}); err == nil {
		t.Fatal("wrong owner wrote")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopen, err := fb.OpenFolderMedia(ft.NewStorage(after, nil), b)
	if err != nil {
		t.Fatal(err)
	}
	defer reopen.Close()
	fresh := access("owner", "epoch", "next-session")
	found, err := reopen.List(fresh, projects.ID)
	if err != nil || len(found.Children) != 1 || found.Children[0] != invoices || found.Current.Revision != 2 || found.Version != 3 {
		t.Fatalf("reopen: %+v %v", found, err)
	}
}

func TestOwnedFolderRefusesRevocationAndUncertainWrite(t *testing.T) {
	a := access("owner", "epoch", "first")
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
	current, err := f.List(a, "root")
	if err != nil {
		t.Fatal(err)
	}
	q := fb.FolderCreateRequest{Parent: "root", Name: "Invoices", ParentRevision: current.Current.Revision, Version: current.Version, Generation: current.Generation}
	pause := a.PauseAdmission()
	defer pause.Release()
	done := make(chan error, 1)
	go func() { _, e := f.Create(a, q); done <- e }()
	select {
	case <-pause.Reached:
	case <-time.After(2 * time.Second):
		t.Fatal("write never reached live admission")
	}
	a.Revoke()
	pause.Release()
	if err := <-done; err == nil {
		t.Fatal("revoked owner mutation succeeded")
	}
	held, err := disk.Load()
	if err != nil || !bytes.Equal(held.Raw, raw) {
		t.Fatal("revoked write changed the medium")
	}
	a2 := access("owner", "epoch", "second")
	disk.FailOnce(ft.PointBeforeRename, errors.New("synthetic uncertain index commit"))
	if v, e := f.Create(a2, q); e == nil || v.ID != "" {
		t.Fatal("uncertain write returned a successful result")
	}
	if _, e := f.Create(a2, q); e == nil {
		t.Fatal("same process retried uncertain write")
	}
	if v, e := f.List(a2, "root"); e == nil || len(v.Children) != 0 {
		t.Fatal("fenced store published a live list")
	}
}

func TestOwnedFolderMovePersistsHierarchyAndRefusesUnsafeChanges(t *testing.T) {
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
	create := func(parent, name string) fb.FolderRecord {
		t.Helper()
		v := list(parent)
		x, e := f.Create(a, fb.FolderCreateRequest{Parent: parent, Name: name, ParentRevision: v.Current.Revision, Version: v.Version, Generation: v.Generation})
		if e != nil {
			t.Fatal(e)
		}
		return x
	}
	left := create("root", "Projects")
	right := create("root", "Archive")
	folder := create(left.ID, "合同归档")
	child := create(folder.ID, "Invoices")
	req := func(from, to, id string) fb.FolderMoveRequest {
		s, d, n := list(from), list(to), list(id)
		return fb.FolderMoveRequest{From: from, To: to, Folder: id, FromRevision: s.Current.Revision, ToRevision: d.Current.Revision, FolderRevision: n.Current.Revision, Version: n.Version, Generation: n.Generation}
	}
	assertRefused := func(who fb.Access, q fb.FolderMoveRequest) {
		t.Helper()
		before, e := disk.Load()
		if e != nil {
			t.Fatal(e)
		}
		if x, e := f.Move(who, q); e == nil || x.ID != "" {
			t.Fatalf("unexpected move: %+v %v", x, e)
		}
		after, e := disk.Load()
		if e != nil || !bytes.Equal(before.Raw, after.Raw) {
			t.Fatal("refused move changed disk")
		}
	}
	v1, err := disk.Load()
	if err != nil || !bytes.Contains(v1.Raw, []byte("\"format\":\"happy-owned-folders-v1\"")) {
		t.Fatal("creation did not preserve v1")
	}
	assertRefused(a, req(left.ID, child.ID, folder.ID))
	collision := create(right.ID, "Work")
	other := create(left.ID, "WORK")
	assertRefused(a, req(left.ID, right.ID, other.ID))
	q := req(left.ID, right.ID, folder.ID)
	assertRefused(access("other", "epoch", "s"), q)
	z, err := f.Move(a, q)
	if err != nil || z.ID != folder.ID || z.Parent != right.ID || z.Revision != q.FolderRevision+1 || z.Name != "合同归档" {
		t.Fatalf("move: %+v %v", z, err)
	}
	assertRefused(a, q)
	if v := list(left.ID); len(v.Children) != 1 || v.Children[0] != other {
		t.Fatalf("old parent: %+v", v)
	}
	added := create(folder.ID, "Receipts")
	after, err := disk.Load()
	if err != nil || !bytes.Contains(after.Raw, []byte("\"format\":\"happy-owned-folders-v2\"")) {
		t.Fatal("success did not persist v2")
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := fb.OpenFolderMedia(ft.NewStorage(after, nil), b)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	a2 := access("owner", "epoch", "new-session")
	branch, err := reopened.List(a2, folder.ID)
	if err != nil || branch.Current.Parent != right.ID || len(branch.Children) != 2 || branch.Children[0] != child || branch.Children[1] != added {
		t.Fatalf("reopened branch: %+v %v", branch, err)
	}
	dest, err := reopened.List(a2, right.ID)
	if err != nil || len(dest.Children) != 2 || dest.Children[0] != collision || dest.Children[1] != branch.Current {
		t.Fatalf("reopened destination: %+v %v", dest, err)
	}
}
