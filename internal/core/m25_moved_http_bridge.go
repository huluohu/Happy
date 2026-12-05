//go:build happy_m25_native_proof

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	fb "happy.local/happy/internal/filebrowser"
	"os"
	"path/filepath"
	"time"
)

const movedReadManifestName = "folders-moved-read-only-manifest.json"

type movedReadManifest struct {
	Mode          string
	Main, Current [32]byte
	Binding       initialFolderGuardBinding
	Review        string
	Init          folderTerminalReceiptProof
	MoveID        string
}

// MovedHTTPProofAnchor is used by owned tagged tests only. Its independent
// provenance file is produced by the genuine fixture, never from candidates.
type MovedHTTPProofAnchor struct {
	Manifest                [32]byte
	Checkpoint, Publication []byte
	Chosen                  fb.NativeCreateReceipt
	Published               fb.Receipt
	Move                    fb.NativeCombinedMoveReceipt
}
type MovedHTTPProofView struct {
	Generation uint64
	View       fb.NativeMovedFixtureView
}
type MovedHTTPReadProof struct {
	root     *os.Root
	lock     *os.File
	auth     *Gateway
	expected movedReadManifest
	manifest [32]byte
	known    fb.NativeCombinedMoveReceipt
	format   fb.NativeCombinedMoveFormat
}

func (x *MovedHTTPReadProof) OwnerGateway() *Gateway { return x.auth }
func (x *MovedHTTPReadProof) Close() {
	if x.auth != nil {
		x.auth.Close()
	}
	x.lock.Close()
	x.root.Close()
}
func OpenMovedHTTPReadProof(ctx context.Context, dir string, anchor MovedHTTPProofAnchor) (*MovedHTTPReadProof, error) {
	deny := func() (*MovedHTTPReadProof, error) { return nil, fail("files_storage_unavailable") }
	if anchor.Manifest == ([32]byte{}) || anchor.Move.Status != "committed" {
		return deny()
	}
	root, e := openLocalPrivateInputRoot(dir)
	if e != nil {
		return deny()
	}
	lock, e := existingFolderReadLock(root)
	if e != nil {
		root.Close()
		return deny()
	}
	x := &MovedHTTPReadProof{root: root, lock: lock, manifest: anchor.Manifest, known: anchor.Move}
	raw, e := localRead(root, movedReadManifestName, 8192)
	var m movedReadManifest
	if e != nil || sha256.Sum256(raw) != anchor.Manifest || json.Unmarshal(raw, &m) != nil ||
		m.Mode != "moved-v3-read-only" || m.MoveID != anchor.Move.ID {
		x.Close()
		return deny()
	}
	controlled, e := json.Marshal(m)
	if e != nil || !bytes.Equal(controlled, raw) {
		x.Close()
		return deny()
	}
	x.expected = m
	b := m.Binding
	fmt := fb.NewNativeV3FixtureFormat(b.OwnerID, b.Epoch, b.StoreID, b.Incarnation, m.Main)
	fmt, e = fmt.WithNativeCreatedCheckpoint(anchor.Checkpoint, sha256.Sum256(anchor.Checkpoint), anchor.Chosen.Review.ID, anchor.Chosen)
	if e != nil {
		x.Close()
		return deny()
	}
	x.format, e = fmt.WithNativeMovement(anchor.Publication, sha256.Sum256(anchor.Publication), anchor.Published)
	if e != nil {
		x.Close()
		return deny()
	}
	if _, e = x.observe(ctx); e != nil {
		x.Close()
		return deny()
	}
	main, e := localRead(root, "state.json", stateMaxBytes)
	defer clear(main)
	var t folderMainTerminalProof
	if e != nil || sha256.Sum256(main) != m.Main || json.Unmarshal(main, &t) != nil || t.Receipt != m.Init {
		x.Close()
		return deny()
	}
	prep, e := observeFolderMainPreparation(t.Prepare)
	stamp, se := time.Parse(folderCompletionStamp, t.Receipt.Finished)
	if e != nil || se != nil || !stamp.After(prep.Job.AdmittedAt) || prep.Plan.Binding != m.Binding || prep.Consent == nil || prep.Consent.ReviewDigest != m.Review {
		x.Close()
		return deny()
	}
	exact, e := json.Marshal(folderTerminalProofEnvelope(t.Prepare, prep, stamp.Format(folderCompletionStamp)))
	defer clear(exact)
	if e != nil || !bytes.Equal(exact, main) {
		x.Close()
		return deny()
	}
	state, e := localDecodeState(prep.Base)
	if e != nil || state.Identity == nil || state.WriteBlocked {
		x.Close()
		return deny()
	}
	// No writer, runtime or lifecycle exposed by this narrow fallback gateway.
	x.auth = &Gateway{state: state, now: time.Now}
	return x, nil
}
func (x *MovedHTTPReadProof) observe(ctx context.Context) (fb.NativeMovedFixtureView, error) {
	deny := func() (fb.NativeMovedFixtureView, error) {
		return fb.NativeMovedFixtureView{}, fail("files_storage_unavailable")
	}
	check := func() bool {
		actual, e := x.root.Stat(".")
		named, ne := os.Lstat(x.root.Name())
		held, he := x.lock.Stat()
		namedLock, le := x.root.Lstat("state.json.lock")
		main, me := localRead(x.root, "state.json", stateMaxBytes)
		defer clear(main)
		manifest, ce := localRead(x.root, movedReadManifestName, 8192)
		marker, ke := localRead(x.root, "state.json.identity-required", 128)
		_, je := x.root.Lstat(localJournalName)
		return e == nil && ne == nil && he == nil && le == nil && me == nil && ce == nil && ke == nil && os.IsNotExist(je) &&
			os.SameFile(actual, named) && privateFileDirectory(named) && os.SameFile(held, namedLock) && localPrivateFile(x.lock, held) &&
			localCheckAncestry(x.root.Name(), false) == nil && sha256.Sum256(main) == x.expected.Main && sha256.Sum256(manifest) == x.manifest && string(marker) == identityMarker
	}
	if ctx.Err() != nil || !check() {
		return deny()
	}
	path := filepath.Join(x.root.Name(), privateFileRootName)
	before, e := os.Lstat(path)
	if e != nil {
		return deny()
	}
	reader, e := OpenPrivateFileInspection(path)
	if e != nil {
		return deny()
	}
	view, e := x.format.InspectMovedView(ctx, reader, x.expected.Current, x.known)
	ce := reader.Close()
	after, ae := os.Lstat(path)
	if e != nil || ce != nil || ae != nil || !privateFileSame(before, after) || !check() || ctx.Err() != nil {
		return deny()
	}
	return view, nil
}
func (x *MovedHTTPReadProof) Read(ctx context.Context, p Principal, folder string) (MovedHTTPProofView, error) {
	deny := func() (MovedHTTPProofView, error) { return MovedHTTPProofView{}, fail("files_storage_unavailable") }
	auth := func() bool {
		x.auth.mu.Lock()
		defer x.auth.mu.Unlock()
		b := x.expected.Binding
		return x.auth.fileInitializationAuthorityLocked(p) == nil && p.Actor == b.OwnerID && p.IdentityEpoch == b.Epoch
	}
	if !auth() {
		return deny()
	}
	v, e := x.observe(ctx)
	if e != nil || v.Folder != folder || !auth() {
		return deny()
	}
	return MovedHTTPProofView{x.known.Generation, v}, nil
}
