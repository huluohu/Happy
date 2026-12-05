//go:build happy_m25_native_proof && (linux || darwin)

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"path/filepath"

	fb "happy.local/happy/internal/filebrowser"
)

const folderCurrentHead = "m25-fresh-folder-head-v1.json"
const folderCurrentPending = "m25-fresh-folder-head.pending"

type folderCurrentHeadRecord struct {
	Schema           int                          `json:"schema"`
	Genesis          [32]byte                     `json:"genesisAnchor"`
	Before           [32]byte                     `json:"approvedPredecessor"`
	BeforeGeneration uint64                       `json:"predecessorGeneration"`
	Current          [32]byte                     `json:"current"`
	Publication      [32]byte                     `json:"publicationReceipt"`
	Terminal         fb.NativeCombinedMoveReceipt `json:"terminal"`
}

func (x *folderReadAnchorSlot) readHeadRecord(name string, target any) ([]byte, error) {
	raw, e := localRead(x.root, name, 8192)
	if e != nil || json.Unmarshal(raw, target) != nil {
		return nil, fail("files_storage_unavailable")
	}
	canonical, e := json.Marshal(target)
	if e != nil || !bytes.Equal(raw, canonical) {
		return nil, fail("files_storage_unavailable")
	}
	return raw, nil
}

func (x *folderReadAnchorSlot) absentHeadName(name string) bool {
	_, e := x.root.Lstat(name)
	return os.IsNotExist(e)
}

func (x *folderReadAnchorSlot) matchHeadOrigin(c *LocalIdentity, w *folderReadAnchorWitness) bool {
	return w != nil && w.self == w && c != nil && c.directory == w.dataRoot && os.SameFile(c.directoryInfo, w.dataIdentity) &&
		x.checkedData(c.directory, c.directoryInfo) && x.absentHeadName(trustAnchorPending)
}

func (x *folderReadAnchorSlot) commitMoveHead(ctx context.Context, c *LocalIdentity, w *folderReadAnchorWitness, f fb.NativeCombinedMoveFormat, s *fb.Store, a fb.Access,
	review *fb.NativeCombinedMoveApproval, consent [32]byte) (fb.NativeCombinedMoveReceipt, [32]byte, error) {
	deny := func() (fb.NativeCombinedMoveReceipt, [32]byte, error) {
		return fb.NativeCombinedMoveReceipt{}, [32]byte{}, fail("files_conflict")
	}
	unknown := func() (fb.NativeCombinedMoveReceipt, [32]byte, error) {
		return fb.NativeCombinedMoveReceipt{}, [32]byte{}, fail("files_storage_uncertain")
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.unknown || ctx.Err() != nil || !x.matchHeadOrigin(c, w) || !x.absentHeadName(folderCurrentHead) ||
		!x.absentHeadName(folderCurrentPending) || a.OwnerID() != w.record.Binding.OwnerID ||
		a.IdentityEpoch() != w.record.Binding.Epoch || a.Check() != nil {
		return deny()
	}
	var anchor folderReadAnchorRecord
	raw, e := x.readHeadRecord(trustAnchorRecord, &anchor)
	if e != nil || !validFolderReadAnchorRecord(anchor) || anchor != w.record {
		return deny()
	}
	originMain, e := localRead(c.root, "state.json", stateMaxBytes)
	defer clear(originMain)
	if e != nil || sha256.Sum256(originMain) != anchor.Main {
		return deny()
	}
	before, g, e := f.NativeHeadBeforeMove(s, a, review, consent)
	if e != nil || before == anchor.Media || g > fb.MaxSafeInteger-2 {
		return deny()
	}
	publication := f.NativePublicationReceiptDigest()
	if publication == ([32]byte{}) {
		return deny()
	}
	pending := folderCurrentHeadRecord{Schema: 1, Genesis: sha256.Sum256(raw), Before: before, BeforeGeneration: g, Publication: publication}
	note, e := json.Marshal(pending)
	if e != nil {
		return deny()
	}
	dir, e := x.root.Open(".")
	if e != nil {
		return deny()
	}
	defer dir.Close()
	held, e := dir.Stat()
	if e != nil || !os.SameFile(held, x.identity) {
		return deny()
	}
	put := func(name string, b []byte) error {
		fd, e := x.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		n, we := fd.Write(b)
		if we == nil && n != len(b) {
			we = io.ErrShortWrite
		}
		if we == nil {
			we = fd.Sync()
		}
		ce := fd.Close()
		if we != nil {
			return we
		}
		return ce
	}
	// The separately held trust slot now owns the exact authorized preimage.
	// Unknown, failed or interrupted native execution cannot produce a head.
	if put(folderCurrentPending, note) != nil || dir.Sync() != nil {
		return unknown()
	}
	receipt, current, e := f.Confirm(s, a, review, consent)
	if e != nil || !validCommittedHead(pending, receipt, current, consent) || a.Check() != nil ||
		!x.matchHeadOrigin(c, w) || ctx.Err() != nil {
		return unknown()
	}
	path := filepath.Join(c.directory, privateFileRootName)
	first, fe := os.Lstat(path)
	reader, re := OpenPrivateFileInspection(path)
	if fe != nil || re != nil {
		if reader != nil {
			reader.Close()
		}
		return unknown()
	}
	observed, frozen, ie := f.Inspect(ctx, reader, current)
	ce := reader.Close()
	after, ae := os.Lstat(path)
	if ie != nil || ce != nil || ae != nil || !privateFileSame(first, after) ||
		observed != receipt || sha256.Sum256(frozen) != before || !x.matchHeadOrigin(c, w) || a.Check() != nil {
		return unknown()
	}
	pending.Current = current
	pending.Terminal = receipt
	body, e := json.Marshal(pending)
	if e != nil || len(body) > 8192 || put(folderCurrentHead, body) != nil || dir.Sync() != nil {
		return unknown()
	}
	var seen folderCurrentHeadRecord
	saved, e := x.readHeadRecord(folderCurrentHead, &seen)
	if e != nil || !bytes.Equal(saved, body) || !x.matchHeadOrigin(c, w) ||
		x.root.Remove(folderCurrentPending) != nil || dir.Sync() != nil {
		x.unknown = true
		return unknown()
	}
	return receipt, current, nil
}

func validCommittedHead(p folderCurrentHeadRecord, r fb.NativeCombinedMoveReceipt, current, d [32]byte) bool {
	return p.Schema == 1 && p.Genesis != ([32]byte{}) && p.Before != ([32]byte{}) && p.BeforeGeneration != 0 &&
		p.BeforeGeneration <= fb.MaxSafeInteger-2 && p.Publication != ([32]byte{}) &&
		current != ([32]byte{}) && current != p.Before && d != ([32]byte{}) && r.Status == "committed" && r.Digest == d &&
		r.Plan.Prior == p.Before && r.Plan.Request.Generation == p.BeforeGeneration && r.Generation == p.BeforeGeneration+2 &&
		r.Plan.ID != "" && r.ID != ""
}

type folderProvenHeadLease struct {
	slot   *folderReadAnchorSlot
	root   *os.Root
	lock   *os.File
	format fb.NativeCombinedMoveFormat
}

func (x *folderReadAnchorSlot) openProvenHead(ctx context.Context, data string, f fb.NativeCombinedMoveFormat) (*folderProvenHeadLease, error) {
	if x == nil || !x.checkedData(data, nil) || ctx.Err() != nil {
		return nil, fail("files_storage_unavailable")
	}
	root, e := openLocalPrivateInputRoot(data)
	if e != nil {
		return nil, fail("files_storage_unavailable")
	}
	lock, e := existingFolderReadLock(root)
	if e != nil {
		root.Close()
		return nil, fail("files_storage_unavailable")
	}
	lease := &folderProvenHeadLease{x, root, lock, f}
	return lease, nil
}

func (l *folderProvenHeadLease) close() { l.lock.Close(); l.root.Close() }

func (x *folderReadAnchorSlot) readProvenHead(ctx context.Context, data string, f fb.NativeCombinedMoveFormat) (folderCurrentHeadRecord, error) {
	lease, e := x.openProvenHead(ctx, data, f)
	if e != nil {
		return folderCurrentHeadRecord{}, e
	}
	defer lease.close()
	_, head, _, e := lease.inspect(ctx)
	return head, e
}

func (l *folderProvenHeadLease) inspect(ctx context.Context) (folderReadAnchorRecord, folderCurrentHeadRecord, fb.NativeMovedFixtureView, error) {
	refuse := func() (folderReadAnchorRecord, folderCurrentHeadRecord, fb.NativeMovedFixtureView, error) {
		return folderReadAnchorRecord{}, folderCurrentHeadRecord{}, fb.NativeMovedFixtureView{}, fail("files_storage_unavailable")
	}
	x, root, lock, f := l.slot, l.root, l.lock, l.format
	data := root.Name()
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.unknown || !x.checkedData(data, nil) || !x.absentHeadName(folderCurrentPending) || !x.absentHeadName(trustAnchorPending) {
		return refuse()
	}
	var g folderReadAnchorRecord
	genesis, e := x.readHeadRecord(trustAnchorRecord, &g)
	if e != nil || !validFolderReadAnchorRecord(g) {
		return refuse()
	}
	var h folderCurrentHeadRecord
	head, e := x.readHeadRecord(folderCurrentHead, &h)
	if e != nil || h.Genesis != sha256.Sum256(genesis) || h.Publication != f.NativePublicationReceiptDigest() || !validCommittedHead(h, h.Terminal, h.Current, h.Terminal.Digest) {
		return refuse()
	}
	held := func() bool {
		info, e := root.Stat(".")
		named, ne := os.Lstat(root.Name())
		bound, be := lock.Stat()
		current, ce := root.Lstat("state.json.lock")
		dev, ino := folderRootNumber(info)
		return e == nil && ne == nil && be == nil && ce == nil && os.SameFile(info, named) &&
			os.SameFile(bound, current) && localPrivateFile(lock, bound) && dev == g.NativeDevice && ino == g.NativeInode &&
			x.checkedData(root.Name(), info) && x.absentHeadName(folderCurrentPending) && x.absentHeadName(trustAnchorPending)
	}
	if !held() {
		return refuse()
	}
	mainInfo, merr := root.Lstat("state.json")
	markerInfo, kerr := root.Lstat("state.json.identity-required")
	checked, e := localRead(root, "state.json", stateMaxBytes)
	defer clear(checked)
	if e != nil || merr != nil || kerr != nil || sha256.Sum256(checked) != g.Main {
		return refuse()
	}
	marker, e := localRead(root, "state.json.identity-required", 128)
	_, je := root.Lstat(localJournalName)
	if e != nil || string(marker) != identityMarker || !os.IsNotExist(je) {
		return refuse()
	}
	path := filepath.Join(data, privateFileRootName)
	first, e := os.Lstat(path)
	if e != nil {
		return refuse()
	}
	reader, e := OpenPrivateFileInspection(path)
	if e != nil {
		return refuse()
	}
	actual, frozen, e := f.Inspect(ctx, reader, h.Current)
	view, ve := f.InspectMovedView(ctx, reader, h.Current, h.Terminal)
	closeE := reader.Close()
	next, ne := os.Lstat(path)
	r1, r1e := localRead(x.root, trustAnchorRecord, 8192)
	r2, r2e := localRead(x.root, folderCurrentHead, 8192)
	mainAgain, mae := localRead(root, "state.json", stateMaxBytes)
	defer clear(mainAgain)
	mainEnd, mee := root.Lstat("state.json")
	markerAgain, kae := localRead(root, "state.json.identity-required", 128)
	markerEnd, kee := root.Lstat("state.json.identity-required")
	_, journal := root.Lstat(localJournalName)
	if mae != nil || mee != nil || kae != nil || kee != nil || !os.IsNotExist(journal) || !bytes.Equal(mainAgain, checked) ||
		!bytes.Equal(markerAgain, marker) || !privateFileSame(mainInfo, mainEnd) || !privateFileSame(markerInfo, markerEnd) {
		return refuse()
	}

	if e != nil || ve != nil || closeE != nil || ne != nil || !privateFileSame(first, next) || actual != h.Terminal || sha256.Sum256(frozen) != h.Before ||
		r1e != nil || r2e != nil || !bytes.Equal(genesis, r1) || !bytes.Equal(head, r2) || !held() || ctx.Err() != nil {
		return refuse()
	}
	return g, h, view, nil
}
