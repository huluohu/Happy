//go:build happy_m25_native_proof && (linux || darwin)

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

type folderColdReadAnchor struct {
	mainHash [32]byte
	terminal folderTerminalReceiptProof
	review   string
}
type folderColdRootView struct {
	Root     string
	Revision uint64
}
type folderColdReadProof struct {
	root   *os.Root
	lock   *os.File
	anchor folderColdReadAnchor
	bound  initialFolderGuardBinding
	auth   *Gateway
}

// Proof-only: no writer, normal runtime, selector, alternate authentication,
// or consumption of an old session. The exact prepare/receipt/consent anchor is
// retained independently from an original successful continuation.
func openFolderColdReadProof(ctx context.Context, directory string, anchor folderColdReadAnchor) (*folderColdReadProof, error) {
	refuse := func() (*folderColdReadProof, error) { return nil, fail("files_storage_unavailable") }
	root, e := openLocalPrivateInputRoot(directory)
	if e != nil {
		return refuse()
	}
	lock, e := siteOpen(root, "state.json.lock")
	if e != nil {
		root.Close()
		return refuse()
	}
	x := &folderColdReadProof{root: root, lock: lock, anchor: anchor}
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		x.close()
		return refuse()
	}
	proof, state, e := x.inspect(ctx)
	if e != nil {
		x.close()
		return refuse()
	}
	x.bound = proof.Plan.Binding
	// Immutable enrollment source only. No old gateway/state writer is reused.
	x.auth = &Gateway{state: state, now: time.Now}
	return x, nil
}

func (x *folderColdReadProof) close() {
	if x.auth != nil {
		x.auth.Close()
	}
	if x.lock != nil {
		x.lock.Close()
	}
	if x.root != nil {
		x.root.Close()
	}
}

func (x *folderColdReadProof) inspect(ctx context.Context) (folderMainPrepareProof, diskState, error) {
	refuse := func() (folderMainPrepareProof, diskState, error) {
		return folderMainPrepareProof{}, diskState{}, fail("files_storage_unavailable")
	}
	if ctx.Err() != nil || x.anchor.terminal.Status != "succeeded" || !validWOLHex(x.anchor.review, 64) {
		return refuse()
	}
	held := func() bool {
		root, e := x.root.Stat(".")
		named, ne := os.Lstat(x.root.Name())
		info, ie := x.lock.Stat()
		entry, le := x.root.Lstat("state.json.lock")
		return e == nil && ne == nil && ie == nil && le == nil && os.SameFile(root, named) && privateFileDirectory(named) &&
			os.SameFile(info, entry) && localPrivateFile(x.lock, info) && localCheckAncestry(x.root.Name(), false) == nil
	}
	if !held() {
		return refuse()
	}
	marker, e := localRead(x.root, "state.json.identity-required", 128)
	if e != nil || string(marker) != identityMarker {
		return refuse()
	}
	if _, e = x.root.Lstat(localJournalName); !os.IsNotExist(e) {
		return refuse()
	}
	before, e := x.root.Lstat("state.json")
	raw, re := localRead(x.root, "state.json", stateMaxBytes)
	defer clear(raw)
	if e != nil || re != nil || sha256.Sum256(raw) != x.anchor.mainHash {
		return refuse()
	}
	var terminal folderMainTerminalProof
	if json.Unmarshal(raw, &terminal) != nil {
		return refuse()
	}
	prep, e := observeFolderMainPreparation(terminal.Prepare)
	if e != nil || prep.Consent == nil || prep.Consent.ReviewDigest != x.anchor.review {
		return refuse()
	}
	state, e := localDecodeState(prep.Base)
	if e != nil || state.Identity == nil || state.WriteBlocked {
		return refuse()
	}
	mediaPath := filepath.Join(x.root.Name(), privateFileRootName)
	m0, e := os.Lstat(mediaPath)
	if e != nil {
		return refuse()
	}
	receipt, e := observeFolderTerminalProof(ctx, x.root)
	after, ae := x.root.Lstat("state.json")
	m1, me := os.Lstat(mediaPath)
	again, ge := localRead(x.root, "state.json", stateMaxBytes)
	defer clear(again)
	latestMarker, ke := localRead(x.root, "state.json.identity-required", 128)
	if e != nil || ae != nil || me != nil || ge != nil || ke != nil || receipt != x.anchor.terminal ||
		!privateFileSame(before, after) || !privateFileSame(m0, m1) || !bytes.Equal(raw, again) || !bytes.Equal(marker, latestMarker) ||
		!held() || ctx.Err() != nil {
		return refuse()
	}
	if _, e = x.root.Lstat(localJournalName); !os.IsNotExist(e) {
		return refuse()
	}
	return prep, state, nil
}
func (x *folderColdReadProof) authenticate(ctx context.Context, user, password, session string) (Principal, error) {
	p, e := x.auth.AuthenticateIdentity(user, password, session)
	if e != nil {
		return Principal{}, fail("files_forbidden")
	}
	if _, e = x.read(ctx, p, "3"); e != nil {
		x.auth.RevokeAccountSession(p)
		return Principal{}, e
	}
	return p, nil
}
func (x *folderColdReadProof) read(ctx context.Context, p Principal, version string) (folderColdRootView, error) {
	if version != "3" {
		return folderColdRootView{}, fail("files_protocol_incompatible")
	}
	eligible := func() bool {
		x.auth.mu.Lock()
		defer x.auth.mu.Unlock()
		return x.auth.fileInitializationAuthorityLocked(p) == nil && p.Actor == x.bound.OwnerID && p.IdentityEpoch == x.bound.Epoch
	}
	if !eligible() {
		return folderColdRootView{}, fail("files_forbidden")
	}
	pair, _, e := x.inspect(ctx)
	if e != nil || pair.Plan.Binding != x.bound || !eligible() {
		return folderColdRootView{}, fail("files_storage_unavailable")
	}
	// bf455 admits only this fixed empty root; no mutable list projection.
	return folderColdRootView{Root: "root", Revision: 1}, nil
}

func TestM25ColdFreshOwnerReadLifecycle(t *testing.T) {
	ctx := context.Background()
	old, _ := fileInitializationGateway(t)
	old.Close()
	c, e := OpenLocalIdentity(old.path, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	p, e := c.g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "original-owned")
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
	receipt, e := observeFolderTerminalProof(ctx, c.root)
	if e != nil {
		t.Fatal(e)
	}
	main := privateTestBytes(t, c.g.path)
	indexPath := filepath.Join(c.directory, privateFileRootName, "index.json")
	index := privateTestBytes(t, indexPath)
	anchor := folderColdReadAnchor{sha256.Sum256(main), receipt, d}
	dir := c.directory
	if _, e = openFolderColdReadProof(ctx, dir, anchor); e == nil {
		t.Fatal("cold reader bypassed live original native lock")
	}
	c.Close()
	wrong := anchor
	wrong.review = string(bytes.Repeat([]byte("0"), 64))
	if _, e = openFolderColdReadProof(ctx, dir, wrong); e == nil {
		t.Fatal("unbound consent accepted")
	}
	legacy, _ := fileInitializationGateway(t)
	legacyDir := filepath.Dir(legacy.path)
	legacyRaw := privateTestBytes(t, legacy.path)
	legacy.Close()
	legacyAnchor := anchor
	legacyAnchor.mainHash = sha256.Sum256(legacyRaw)
	if _, e = openFolderColdReadProof(ctx, legacyDir, legacyAnchor); e == nil {
		t.Fatal("legacy state opened by proof")
	}
	reader, e := openFolderColdReadProof(ctx, dir, anchor)
	if e != nil {
		t.Fatal(e)
	}
	defer reader.close()
	if out, e := reader.read(ctx, p, "3"); e == nil || out != (folderColdRootView{}) {
		t.Fatal("original session transplanted")
	}
	fresh, e := reader.authenticate(ctx, "fixture-owner", "synthetic persistent identity fixture", "fresh-owned")
	if e != nil {
		t.Fatal(e)
	}
	if out, e := reader.read(ctx, fresh, "3"); e != nil || out != (folderColdRootView{"root", 1}) {
		t.Fatal("fresh actual owner did not read exact empty root", e)
	}
	if out, e := reader.read(ctx, fresh, "2"); e == nil || out != (folderColdRootView{}) {
		t.Fatal("legacy wire format returned a result")
	}
	pending := filepath.Join(dir, localJournalName)
	privateTestWrite(t, pending, []byte("synthetic pending evidence"))
	if out, e := reader.read(ctx, fresh, "3"); e == nil || out != (folderColdRootView{}) {
		t.Fatal("pending evidence returned a result")
	}
	if e = os.Remove(pending); e != nil {
		t.Fatal(e)
	}
	mixed, e := fb.InitialImage(a.Plan.Binding.StoreID)
	if e != nil {
		t.Fatal(e)
	}
	privateTestWrite(t, indexPath, mixed)
	if out, e := reader.read(ctx, fresh, "3"); e == nil || out != (folderColdRootView{}) || !bytes.Equal(mixed, privateTestBytes(t, indexPath)) {
		t.Fatal("mixed media returned a result or changed")
	}
	privateTestWrite(t, indexPath, index)
	reader.auth.RevokeAccountSession(fresh)
	if out, e := reader.read(ctx, fresh, "3"); e == nil || out != (folderColdRootView{}) {
		t.Fatal("revoked fresh session read")
	}
	if !bytes.Equal(main, privateTestBytes(t, filepath.Join(dir, "state.json"))) || !bytes.Equal(index, privateTestBytes(t, indexPath)) {
		t.Fatal("read lifecycle changed owned bytes")
	}
}
