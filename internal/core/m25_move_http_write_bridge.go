//go:build happy_m25_native_proof

package core

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"sync"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

type MovedHTTPWriteProof struct {
	reference   *MovedHTTPReadProof
	root        *os.Root
	lock        *os.File
	store       *fb.Store
	mu          sync.Mutex
	review      *fb.NativeCombinedMoveApproval
	reviewOwner Principal
	digest      [32]byte
	result      [32]byte
	terminal    fb.NativeCombinedMoveReceipt
	frozen      bool
	owned       *privateFileStorage
}

func OpenMovedHTTPWriteProof(ctx context.Context, reference *MovedHTTPReadProof, target string, independent []byte) (*MovedHTTPWriteProof, error) {
	deny := func() (*MovedHTTPWriteProof, error) { return nil, fail("files_storage_unavailable") }
	if _, e := reference.observe(ctx); e != nil {
		return deny()
	}
	root, e := openLocalPrivateInputRoot(target)
	if e != nil {
		return deny()
	}
	lock, e := existingFolderReadLock(root)
	if e != nil {
		root.Close()
		return deny()
	}
	x := &MovedHTTPWriteProof{reference: reference, root: root, lock: lock}
	if !x.held() {
		x.Close()
		return deny()
	}
	handle, e := OpenPrivateFileStorage(filepath.Join(target, privateFileRootName))
	if e != nil {
		x.Close()
		return deny()
	}
	x.owned = handle.(*privateFileStorage)
	x.store, e = reference.format.Open(handle, sha256.Sum256(independent))
	if e != nil {
		handle.Close()
		x.Close()
		return deny()
	}
	return x, nil
}
func (x *MovedHTTPWriteProof) Close() {
	if x.store != nil {
		x.store.Close()
	}
	x.lock.Close()
	x.root.Close()
}
func (x *MovedHTTPWriteProof) held() bool {
	actual, e := x.root.Stat(".")
	named, ne := os.Lstat(x.root.Name())
	lock, le := x.lock.Stat()
	path, pe := x.root.Lstat("state.json.lock")
	main, me := localRead(x.root, "state.json", stateMaxBytes)
	defer clear(main)
	marker, ke := localRead(x.root, "state.json.identity-required", 128)
	_, je := x.root.Lstat(localJournalName)
	return e == nil && ne == nil && le == nil && pe == nil && me == nil && ke == nil && os.IsNotExist(je) &&
		privateFileDirectory(named) && os.SameFile(actual, named) && os.SameFile(lock, path) && localPrivateFile(x.lock, lock) &&
		sha256.Sum256(main) == x.reference.expected.Main && string(marker) == identityMarker
}

type movedHTTPOwnerAccess struct {
	holder   *MovedHTTPWriteProof
	p        Principal
	ctx      context.Context
	book     uint64
	deadline time.Time
}

func (a *movedHTTPOwnerAccess) OwnerID() string          { return a.p.Actor }
func (a *movedHTTPOwnerAccess) IdentityEpoch() string    { return a.p.IdentityEpoch }
func (a *movedHTTPOwnerAccess) IdentityVersion() uint64  { return a.book }
func (a *movedHTTPOwnerAccess) SessionBinding() string   { return a.p.Session }
func (a *movedHTTPOwnerAccess) Context() context.Context { return a.ctx }
func (a *movedHTTPOwnerAccess) Close()                   {}
func (a *movedHTTPOwnerAccess) Check() error             { return a.AdmitMutation(func() error { return nil }) }
func (a *movedHTTPOwnerAccess) AdmitMutation(call func() error) error {
	x := a.holder.reference
	g := x.auth
	g.mu.Lock()
	defer g.mu.Unlock()
	b := x.expected.Binding
	if a.ctx.Err() != nil || !g.now().Before(a.deadline) || g.fileInitializationAuthorityLocked(a.p) != nil ||
		g.state.Identity.Version() != a.book || a.p.Actor != b.OwnerID || a.p.IdentityEpoch != b.Epoch {
		return fail("files_forbidden")
	}
	return call()
}
func (x *MovedHTTPWriteProof) grant(ctx context.Context, p Principal) (*movedHTTPOwnerAccess, error) {
	a := &movedHTTPOwnerAccess{x, p, ctx, x.reference.auth.state.Identity.Version(), time.Now().Add(time.Minute)}
	if x.frozen || !x.held() || a.Check() != nil {
		return nil, fail("files_forbidden")
	}
	return a, nil
}
func (x *MovedHTTPWriteProof) Preview(ctx context.Context, p Principal, input fb.NativeMoveHTTPDescription) (fb.NativeMoveHTTPDescription, [32]byte, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	deny := func() (fb.NativeMoveHTTPDescription, [32]byte, error) {
		return fb.NativeMoveHTTPDescription{}, [32]byte{}, fail("files_conflict")
	}
	access, e := x.grant(ctx, p)
	if e != nil || x.review != nil || x.result != ([32]byte{}) {
		return deny()
	}
	plan, d, e := x.reference.format.Preview(x.store, access, input.Source, input.Destination, input.Folder)
	if e != nil {
		return deny()
	}
	got := plan.DescribeHTTPProof()
	if got.FolderRevision != input.FolderRevision || got.SourceRevision != input.SourceRevision || got.DestinationRevision != input.DestinationRevision || got.Generation != input.Generation {
		return deny()
	}
	x.review, x.digest, x.reviewOwner = plan, d, p
	return got, d, nil
}
func (x *MovedHTTPWriteProof) Confirm(ctx context.Context, p Principal, id string, d [32]byte) (fb.NativeCombinedMoveReceipt, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	deny := func() (fb.NativeCombinedMoveReceipt, error) {
		return fb.NativeCombinedMoveReceipt{}, fail("files_conflict")
	}
	access, e := x.grant(ctx, p)
	if e != nil || x.review == nil || !sameAccountPrincipal(x.reviewOwner, p) || x.review.DescribeHTTPProof().ID != id || x.digest != d || x.result != ([32]byte{}) {
		return deny()
	}
	if !time.Now().Before(x.review.DescribeHTTPProof().Expires) {
		x.review = nil
		return deny()
	}
	original := x.review
	x.review = nil
	receipt, exact, e := x.reference.format.Confirm(x.store, access, original, d)
	if blocked, _ := x.store.AuthorityState(); blocked || e == nil && !x.held() {
		x.frozen = true
		return fb.NativeCombinedMoveReceipt{}, fail("files_storage_uncertain")
	}
	if e != nil {
		return deny()
	}
	x.result, x.terminal = exact, receipt
	return receipt, nil
}
func (x *MovedHTTPWriteProof) List(ctx context.Context, p Principal, parent string) (map[string]string, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	access, e := x.grant(ctx, p)
	if e != nil || x.result == ([32]byte{}) {
		return nil, fail("files_forbidden")
	}
	return x.reference.format.List(x.store, access, parent, x.result)
}

// Tagged fixture-only native faultpoint. The standard no-tag build has no
// route or switch exposing this fixture or its writer.
func (x *MovedHTTPWriteProof) InjectOwnedTerminalFault() {
	x.mu.Lock()
	defer x.mu.Unlock()
	hits := 0
	x.owned.fault = func(point string) error {
		if point == "before_rename" {
			hits++
			if hits == 2 {
				return fail("owned_test_terminal_interrupt")
			}
		}
		return nil
	}
}
func (x *MovedHTTPWriteProof) ReadSameRoot(ctx context.Context, p Principal, folder string) (MovedHTTPProofView, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	deny := func() (MovedHTTPProofView, error) { return MovedHTTPProofView{}, fail("files_storage_unavailable") }
	a, e := x.grant(ctx, p)
	if e != nil || x.result == ([32]byte{}) || x.terminal.Status != "committed" {
		return deny()
	}
	mediaPath := filepath.Join(x.root.Name(), privateFileRootName)
	before, e := os.Lstat(mediaPath)
	if e != nil {
		return deny()
	}
	read, e := OpenPrivateFileInspection(mediaPath)
	if e != nil {
		return deny()
	}
	view, e := x.reference.format.InspectMovedView(ctx, read, x.result, x.terminal)
	ce := read.Close()
	after, ae := os.Lstat(mediaPath)
	if e != nil || ce != nil || ae != nil || !privateFileSame(before, after) || !x.held() || a.Check() != nil || view.Folder != folder {
		return deny()
	}
	return MovedHTTPProofView{x.terminal.Generation, view}, nil
}
