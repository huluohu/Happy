//go:build happy_m25_native_proof && (linux || darwin)

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestM25NativeNonemptyOwnedRead(t *testing.T) {
	ctx := context.Background()
	seed, _ := fileInitializationGateway(t)
	seed.Close()
	origin, e := OpenLocalIdentity(seed.path, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer origin.Close()
	p, e := origin.g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "exact fresh origin")
	if e != nil {
		t.Fatal(e)
	}
	review, d, e := origin.g.previewFreshFolderAdmission(p, origin.g.state.Version, initialFolderOwnerAcknowledgement{true, true, true})
	if e != nil {
		t.Fatal(e)
	}
	admit, e := origin.g.admitFreshFolderInMemory(p, review, d)
	if e != nil {
		t.Fatal(e)
	}
	if e = commitClaimedFolderFlightProof(ctx, origin, p, review, d, admit); e != nil {
		t.Fatal(e)
	}
	terminal, e := observeFolderTerminalProof(ctx, origin.root)
	if e != nil || terminal.Job != admit.Job.ID {
		t.Fatal("unverified origin")
	}
	main := privateTestBytes(t, origin.g.path)
	marker := privateTestBytes(t, origin.g.path+".identity-required")
	anchor := sha256.Sum256(main)
	var outer folderMainTerminalProof
	if json.Unmarshal(main, &outer) != nil || outer.Receipt != terminal {
		t.Fatal("unverified main receipt")
	}
	prep, e := observeFolderMainPreparation(outer.Prepare)
	if e != nil || prep.Consent == nil || prep.Consent.ReviewDigest != d {
		t.Fatal("unverified original consent")
	}
	b := prep.Plan.Binding

	// A separate staging fixture, not a persisted migration of the origin.
	// Ordinary upload/publish really uses the native adapter and the exact
	// enrolled identity claims from the owned proof, supplied to Store test access.
	dir := localPrivateDir(t)
	path := filepath.Join(dir, privateFileRootName)
	lock, e := lockState(filepath.Join(dir, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	native, e := CreatePrivateFileStorage(path)
	if e != nil {
		t.Fatal(e)
	}
	initial, e := fb.InitialImage(b.StoreID)
	if e != nil {
		t.Fatal(e)
	}
	privateTestCommit(t, native, fb.ImageIdentity{}, initial)
	store, e := fb.Open(native, b.StoreID)
	if e != nil {
		t.Fatal(e)
	}
	owned := ft.NewAccess(ft.Claims{OwnerID: b.OwnerID, Epoch: b.Epoch, SessionBinding: "owned proof publishing", IdentityVersion: prep.Plan.BookVersion, ExpiresAt: time.Now().Add(time.Hour)}, nil)
	body := []byte("native actual publication in nested fixture")
	r := folderNativePublish(t, store, owned, "owned.txt", "k-00000000000000000000000000000001", body)
	prior, e := native.Load()
	if e != nil {
		t.Fatal(e)
	}
	if e = store.Close(); e != nil {
		t.Fatal(e)
	}
	newRaw, inspect, e := fb.BuildNativeNonemptyProof(prior, r, b.OwnerID, b.Epoch, b.StoreID, b.Incarnation, anchor)
	if e != nil {
		t.Fatal(e)
	}
	storage, e := OpenPrivateFileStorage(path)
	if e != nil {
		t.Fatal(e)
	}
	privateTestCommit(t, storage, prior.Identity, newRaw)
	if e = storage.Close(); e != nil {
		t.Fatal(e)
	}
	pathMain := filepath.Join(dir, "state.json")
	privateTestWrite(t, pathMain, main)
	privateTestWrite(t, pathMain+".identity-required", marker)
	if e = lock.Close(); e != nil {
		t.Fatal(e)
	}

	root, e := openLocalPrivateInputRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	coldLock, e := siteOpen(root, "state.json.lock")
	if e != nil {
		t.Fatal(e)
	}
	defer coldLock.Close()
	if e = syscall.Flock(int(coldLock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		t.Fatal(e)
	}
	state, e := localDecodeState(prep.Base)
	if e != nil {
		t.Fatal(e)
	}
	auth := &Gateway{state: state, now: time.Now}
	defer auth.Close()
	fresh, e := auth.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "fresh scoped read")
	if e != nil {
		t.Fatal(e)
	}
	eligible := func(who Principal) bool {
		auth.mu.Lock()
		defer auth.mu.Unlock()
		return auth.fileInitializationAuthorityLocked(who) == nil && who.Actor == b.OwnerID && who.IdentityEpoch == b.Epoch
	}
	if eligible(p) {
		t.Fatal("old session reused")
	}
	boundCheck := func() bool {
		named, ne := os.Lstat(dir)
		actual, ae := root.Stat(".")
		current, ce := root.Lstat("state.json.lock")
		locked, le := coldLock.Stat()
		m, me := localRead(root, "state.json", stateMaxBytes)
		defer clear(m)
		mark, ke := localRead(root, "state.json.identity-required", 128)
		_, je := root.Lstat(localJournalName)
		return ne == nil && ae == nil && ce == nil && le == nil && me == nil && ke == nil && os.IsNotExist(je) &&
			os.SameFile(named, actual) && os.SameFile(current, locked) && localPrivateFile(coldLock, locked) && sha256.Sum256(m) == anchor && bytes.Equal(mark, marker)
	}
	read := func(parent, version string, w Principal) ([]string, error) {
		refuse := func() ([]string, error) { return nil, fail("files_storage_unavailable") }
		if version != "3" || !eligible(w) || !boundCheck() {
			return refuse()
		}
		m0, e := os.Lstat(path)
		if e != nil {
			return refuse()
		}
		media, e := OpenPrivateFileInspection(path)
		if e != nil {
			return refuse()
		}
		view, e := inspect(ctx, media, parent)
		ce := media.Close()
		m1, ae := os.Lstat(path)
		if e != nil || ce != nil || ae != nil || !privateFileSame(m0, m1) || !eligible(w) || !boundCheck() {
			return refuse()
		}
		var got []string
		for _, child := range view.Folders {
			got = append(got, child.Name)
		}
		for _, file := range view.Files {
			if file != r.After {
				return refuse()
			}
			got = append(got, file.Name)
		}
		return got, nil
	}
	for _, x := range []struct{ id, want string }{
		{"root", "归档"}, {"d-11111111111111111111111111111111", "资料"}, {"d-22222222222222222222222222222222", "owned.txt"},
	} {
		got, e := read(x.id, "3", fresh)
		if e != nil || len(got) != 1 || got[0] != x.want {
			t.Fatalf("exact nested view %s: %v", x.want, e)
		}
	}
	if got, e := read("root", "2", fresh); e == nil || len(got) > 0 {
		t.Fatal("legacy read admitted")
	}
	pending := filepath.Join(dir, localJournalName)
	privateTestWrite(t, pending, []byte("synthetic pending"))
	if got, e := read("root", "3", fresh); e == nil || len(got) > 0 {
		t.Fatal("uncertain main accepted")
	}
	if e = os.Remove(pending); e != nil {
		t.Fatal(e)
	}
	index := filepath.Join(path, "index.json")
	privateTestWrite(t, index, prior.Raw)
	if got, e := read("root", "3", fresh); e == nil || len(got) > 0 || !bytes.Equal(prior.Raw, privateTestBytes(t, index)) {
		t.Fatal("mixed legacy companion accepted or disturbed")
	}
	privateTestWrite(t, index, newRaw)
	auth.RevokeAccountSession(fresh)
	if got, e := read("root", "3", fresh); e == nil || len(got) > 0 {
		t.Fatal("revoked account read")
	}
	if !bytes.Equal(main, privateTestBytes(t, pathMain)) || !bytes.Equal(newRaw, privateTestBytes(t, index)) {
		t.Fatal("native inspection mutated canonical bytes")
	}
}
