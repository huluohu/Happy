//go:build happy_m25_native_proof && (linux || darwin)

package core

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

const trustAnchorRecord = "m25-fresh-folder-anchor-v1.json"
const trustAnchorPending = "m25-fresh-folder-anchor.pending"

type folderReadAnchorRecord struct {
	Schema       int                       `json:"schema"`
	Mode         string                    `json:"mode"`
	Binding      initialFolderGuardBinding `json:"binding"`
	PlanID       string                    `json:"planId"`
	JobID        string                    `json:"jobId"`
	ReviewDigest string                    `json:"reviewDigest"`
	Main         [32]byte                  `json:"main"`
	Media        [32]byte                  `json:"media"`
	NativeDevice uint64                    `json:"nativeDevice"`
	NativeInode  uint64                    `json:"nativeInode"`
	Manifest     [32]byte                  `json:"manifest"`
}

type folderReadAnchorSlot struct {
	mu        sync.Mutex
	unknown   bool
	finalSync func(*os.File) error
	root      *os.Root
	identity  os.FileInfo
}

type folderReadAnchorWitness struct {
	mu           sync.Mutex
	self         *folderReadAnchorWitness
	spent        bool
	dataRoot     string
	dataIdentity os.FileInfo
	record       folderReadAnchorRecord
	manifest     []byte
}

// Takes ownership of a genuinely pre-opened operator trust root. The candidate
// data directory is never consulted to locate or choose the trust slot.
func newFolderReadAnchorSlot(root *os.Root) (*folderReadAnchorSlot, error) {
	if root == nil {
		return nil, fail("files_storage_unavailable")
	}
	info, e := root.Stat(".")
	x := &folderReadAnchorSlot{root: root, identity: info}
	if e != nil || !x.held() {
		return nil, fail("files_storage_unavailable")
	}
	return x, nil
}

func (x *folderReadAnchorSlot) held() bool {
	if x == nil || x.root == nil {
		return false
	}
	held, e := x.root.Stat(".")
	named, n := os.Lstat(x.root.Name())
	return e == nil && n == nil && os.SameFile(held, x.identity) && os.SameFile(held, named) &&
		privateFileDirectory(named) && localCheckAncestry(x.root.Name(), false) == nil
}

func separateFolderRoots(a, b string) bool {
	within := func(a, b string) bool {
		r, e := filepath.Rel(a, b)
		return e != nil || r == "." || (r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator)))
	}
	return !within(a, b) && !within(b, a)
}

func (x *folderReadAnchorSlot) checkedData(data string, expected os.FileInfo) bool {
	if !x.held() || !filepath.IsAbs(data) || !separateFolderRoots(x.root.Name(), data) ||
		localCheckAncestry(data, false) != nil {
		return false
	}
	info, e := os.Lstat(data)
	return e == nil && privateFileDirectory(info) && !os.SameFile(info, x.identity) &&
		(expected == nil || os.SameFile(info, expected))
}

func (x *folderReadAnchorSlot) install(ctx context.Context, w *folderReadAnchorWitness) error {
	refuse := func() error { return fail("files_storage_unavailable") }
	if x == nil || w == nil || w.self != w {
		return refuse()
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.unknown {
		return fail("files_storage_uncertain")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.spent || ctx.Err() != nil || !x.checkedData(w.dataRoot, w.dataIdentity) {
		return refuse()
	}
	w.spent = true
	if _, e := x.root.Lstat(trustAnchorRecord); !os.IsNotExist(e) {
		return refuse()
	}
	dir, e := x.root.Open(".")
	if e != nil {
		return refuse()
	}
	defer dir.Close()
	info, e := dir.Stat()
	if e != nil || !os.SameFile(info, x.identity) {
		return refuse()
	}
	put := func(name string, b []byte) error {
		f, e := x.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return refuse()
		}
		n, we := f.Write(b)
		if we == nil && n != len(b) {
			we = io.ErrShortWrite
		}
		if we == nil {
			we = f.Sync()
		}
		ce := f.Close()
		if we != nil || ce != nil {
			return refuse()
		}
		return nil
	}
	if e = put(trustAnchorPending, []byte("pending\n")); e != nil || dir.Sync() != nil {
		return refuse()
	}
	raw, e := json.Marshal(w.record)
	if e != nil || !validFolderReadAnchorRecord(w.record) || put(trustAnchorRecord, raw) != nil || dir.Sync() != nil ||
		ctx.Err() != nil || !x.checkedData(w.dataRoot, w.dataIdentity) {
		return refuse()
	}
	saved, e := localRead(x.root, trustAnchorRecord, 8192)
	if e != nil || !bytes.Equal(saved, raw) {
		return refuse()
	}
	// The record is durable before removal. Final namespace publication must
	// also sync the exact held directory before this continuation returns success.
	if x.root.Remove(trustAnchorPending) != nil {
		return refuse()
	}
	syncDirectory := (*os.File).Sync
	if x.finalSync != nil {
		syncDirectory = x.finalSync
	}
	if syncDirectory(dir) != nil || !x.checkedData(w.dataRoot, w.dataIdentity) {
		x.unknown = true
		// The anchor may already exist. Do not claim absence, delete it, or
		// let this same slot issue a success or retry from an uncertain result.
		return fail("files_storage_uncertain")
	}
	return nil
}

func folderRootNumber(info os.FileInfo) (device, inode uint64) {
	if info == nil {
		return 0, 0
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0
	}
	return uint64(s.Dev), uint64(s.Ino)
}

func validFolderReadAnchorRecord(r folderReadAnchorRecord) bool {
	return r.Schema == 1 && r.Mode == "fresh-v3-read-only" && r.NativeInode != 0 &&
		validWOLHex(r.Binding.OwnerID, 64) && validWOLHex(r.Binding.Epoch, 64) &&
		strings.HasPrefix(r.Binding.StoreID, "fs-") && validWOLHex(r.Binding.StoreID[3:], 32) &&
		strings.HasPrefix(r.Binding.Incarnation, "mi-") && validWOLHex(r.Binding.Incarnation[3:], 32) &&
		validWOLHex(r.ReviewDigest, 64) && validWOLHex(r.PlanID, 48) && validWOLHex(r.JobID, 48) && r.PlanID != r.JobID &&
		r.Main != ([32]byte{}) && r.Media != ([32]byte{}) && r.Manifest != ([32]byte{})
}

func heldFolderAnchorRoot(lease *folderReadStartupLease, r folderReadAnchorRecord) bool {
	if lease == nil || lease.root == nil {
		return false
	}
	held, e := lease.root.Stat(".")
	dev, ino := folderRootNumber(held)
	return e == nil && ino != 0 && dev == r.NativeDevice && ino == r.NativeInode
}

// Presence of either separately retained head name irreversibly fences the
// genesis reader. A malformed name or read failure is not permission to fall back.
func (x *folderReadAnchorSlot) genesisStillCurrentLocked() bool {
	return x.absentHeadName(trustAnchorPending) &&
		x.absentHeadName(folderCurrentPending) && x.absentHeadName(folderCurrentHead)
}

func (x *folderReadAnchorSlot) open(ctx context.Context, data string) (*folderReadStartupLease, error) {
	lease, _, err := x.openPinned(ctx, data)
	return lease, err
}

func (x *folderReadAnchorSlot) openPinned(ctx context.Context, data string) (*folderReadStartupLease, folderReadAnchorRecord, error) {

	refuse := func() (*folderReadStartupLease, folderReadAnchorRecord, error) {
		return nil, folderReadAnchorRecord{}, fail("files_storage_unavailable")
	}
	if x == nil {
		return refuse()
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.unknown {
		return nil, folderReadAnchorRecord{}, fail("files_storage_uncertain")
	}
	absent := x.genesisStillCurrentLocked
	if !x.checkedData(data, nil) || !absent() {
		return refuse()
	}
	raw, e := localRead(x.root, trustAnchorRecord, 8192)
	if e != nil {
		return refuse()
	}
	var r folderReadAnchorRecord
	if json.Unmarshal(raw, &r) != nil || !validFolderReadAnchorRecord(r) {
		return refuse()
	}
	canonical, e := json.Marshal(r)
	if e != nil || !bytes.Equal(canonical, raw) {
		return refuse()
	}
	bound := func() bool {
		info, e := os.Lstat(data)
		dev, ino := folderRootNumber(info)
		return e == nil && dev == r.NativeDevice && ino == r.NativeInode
	}
	if !bound() {
		return refuse()
	}
	lease, e := openFolderReadOnlyStartup(ctx, data, r.Manifest)
	if e != nil {
		return refuse()
	}
	m := lease.manifest
	again, ae := localRead(x.root, trustAnchorRecord, 8192)
	if !heldFolderAnchorRoot(lease, r) || m.Binding != r.Binding || m.Mode != r.Mode || m.Review != r.ReviewDigest || m.Main != r.Main ||
		m.Terminal.Plan != r.PlanID || m.Terminal.Job != r.JobID || m.Terminal.Fingerprint != hex.EncodeToString(r.Media[:]) ||
		ae != nil || !bytes.Equal(raw, again) || !absent() || !x.checkedData(data, nil) || !bound() {
		lease.Close()
		return refuse()
	}
	return lease, r, nil
}
