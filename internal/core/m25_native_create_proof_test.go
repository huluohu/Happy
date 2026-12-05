//go:build happy_m25_native_proof

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"path/filepath"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

func TestM25NativeActualDirectoryCreate(t *testing.T) {
	ctx := context.Background()
	seed, _ := fileInitializationGateway(t)
	seed.Close()
	c, e := OpenLocalIdentity(seed.path, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	p, e := c.g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "original create origin")
	if e != nil {
		t.Fatal(e)
	}
	rev, d, e := c.g.previewFreshFolderAdmission(p, c.g.state.Version, initialFolderOwnerAcknowledgement{true, true, true})
	if e != nil {
		t.Fatal(e)
	}
	a, e := c.g.admitFreshFolderInMemory(p, rev, d)
	if e != nil {
		t.Fatal(e)
	}
	if e = commitClaimedFolderFlightProof(ctx, c, p, rev, d, a); e != nil {
		t.Fatal(e)
	}
	if r, e := observeFolderTerminalProof(ctx, c.root); e != nil || r.Job != a.Job.ID {
		t.Fatal("original init absent")
	}
	main := privateTestBytes(t, c.g.path)
	state, e := localDecodeState(c.source)
	if e != nil {
		t.Fatal(e)
	}
	auth := &Gateway{state: state, now: time.Now}
	defer auth.Close()
	bind := a.Plan.Binding
	actual, e := auth.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "read and create real owner")
	if e != nil {
		t.Fatal(e)
	}
	sub, stop := context.WithCancel(ctx)
	defer stop()
	access := &fixturePlacementAccess{auth, actual, bind, sub, stop, time.Now().Add(time.Minute), state.Identity.Version()}
	path := filepath.Join(c.directory, privateFileRootName)
	index := filepath.Join(path, "index.json")
	scope := fb.NewNativeV3FixtureFormat(bind.OwnerID, bind.Epoch, bind.StoreID, bind.Incarnation, sha256.Sum256(main))
	n, e := OpenPrivateFileStorage(path)
	if e != nil {
		t.Fatal(e)
	}
	s, e := scope.OpenNativeCreateProof(n)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	swaps := 0
	n.(*privateFileStorage).fault = func(point string) error {
		if point == "before_rename" {
			swaps++
		}
		return nil
	}
	stale, old, e := scope.PreviewNativeCreate(s, access, "root", 1, "old unaccepted")
	if e != nil {
		t.Fatal(e)
	}
	held := privateTestBytes(t, index)
	create := func(parent string, r uint64, name string) fb.NativeCreateReceipt {
		t.Helper()
		before := privateTestBytes(t, index)
		p, d, e := scope.PreviewNativeCreate(s, access, parent, r, name)
		if e != nil || !bytes.Equal(before, privateTestBytes(t, index)) {
			t.Fatal("preview changed index", e)
		}
		receipt, e := scope.ConfirmNativeCreate(s, access, p, d)
		if e != nil || receipt.ID == "" {
			t.Fatal("actual folder creation failed", e)
		}
		if before = privateTestBytes(t, index); len(before) == 0 {
			t.Fatal("no native frame")
		}
		if _, e = scope.ConfirmNativeCreate(s, access, p, d); e == nil || !bytes.Equal(before, privateTestBytes(t, index)) {
			t.Fatal("replayed create")
		}
		return receipt
	}
	A := create("root", 1, "Straße")
	if bytes.Equal(held, privateTestBytes(t, index)) || A.Review.Parent != "root" {
		t.Fatal("actual A absent")
	}
	previous := privateTestBytes(t, index)
	if _, e = scope.ConfirmNativeCreate(s, access, stale, old); e == nil || !bytes.Equal(previous, privateTestBytes(t, index)) {
		t.Fatal("stale approved lineage wrote")
	}
	if _, _, e = scope.PreviewNativeCreate(s, access, "root", 2, "STRASSE"); e == nil || !bytes.Equal(previous, privateTestBytes(t, index)) {
		t.Fatal("folded collision wrote")
	}
	B := create("root", 2, "目标")
	child := create(A.Review.ID, 1, "内层")
	if swaps != 3 || child.Review.Parent != A.Review.ID || A.ID == B.ID || B.ID == child.ID {
		t.Fatal("unexpected native CAS/IDs", swaps)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	last := privateTestBytes(t, index)
	if _, e = fb.ValidateImage(last, bind.StoreID); e == nil {
		t.Fatal("default legacy reads v3 tree")
	}
	n, e = OpenPrivateFileStorage(path)
	if e != nil {
		t.Fatal(e)
	}
	fresh, e := scope.OpenNativeCreateProof(n)
	if e != nil {
		t.Fatal(e)
	}
	defer fresh.Close()
	p2, e := auth.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "cold fresh owner")
	if e != nil {
		t.Fatal(e)
	}
	sub2, stop2 := context.WithCancel(ctx)
	defer stop2()
	current := &fixturePlacementAccess{auth, p2, bind, sub2, stop2, time.Now().Add(time.Minute), state.Identity.Version()}
	top, e := scope.NativeCreateList(fresh, current, "root")
	if e != nil || len(top) != 2 || top[A.Review.ID] != "Straße" || top[B.Review.ID] != "目标" {
		t.Fatal("exact native root", e)
	}
	nested, e := scope.NativeCreateList(fresh, current, A.Review.ID)
	if e != nil || len(nested) != 1 || nested[child.Review.ID] != "内层" {
		t.Fatal("exact native child", e)
	}
	for _, first := range []fb.NativeCreateReceipt{A, B, child} {
		got, e := scope.NativeCreateReceipt(fresh, current, first.ID)
		if e != nil || got != first {
			t.Fatal("original native create receipt not retained", e)
		}
	}
	if !bytes.Equal(last, privateTestBytes(t, index)) || !bytes.Equal(main, privateTestBytes(t, c.g.path)) {
		t.Fatal("read changed the canonical frames")
	}
}
