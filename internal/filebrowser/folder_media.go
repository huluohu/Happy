package filebrowser

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"slices"
	"sort"
)

// FolderBinding comes from an independently enrolled store, not from requests
// or data read from the media. The disk shape does not itself grant authority.
type FolderBinding struct {
	Store             string `json:"store"`
	Owner             string `json:"owner"`
	Epoch             string `json:"epoch"`
	LargeMediaProfile string `json:"largeMediaProfile,omitempty"`
}

// FolderMedia exposes the narrowly supported operations. It deliberately does
// not expose Store's legacy upload and mutation paths.
const MountedFolderMediaProfile = "mounted-media-v1"
const MaxMountedFolderMediaBytes int64 = 32 << 20
const ownedFolderMountedMediaFormat = "happy-owned-folders-v9"

type FolderMedia struct {
	store   *Store
	binding FolderBinding
}

const (
	ownedFolderFormat                = "happy-owned-folders-v1"
	ownedFolderMoveFormat            = "happy-owned-folders-v2"
	ownedFolderFileFormat            = "happy-owned-folders-v3"
	ownedFolderFileMoveFormat        = "happy-owned-folders-v4"
	ownedFolderRenameFormat          = "happy-owned-folders-v5"
	ownedFolderTrashFormat           = "happy-owned-folders-v6"
	ownedFolderLargeFormat           = "happy-owned-folders-v7"
	ownedFolderDirectoryRenameFormat = "happy-owned-folders-v8"
)

type folderNamespace struct {
	Binding       FolderBinding         `json:"binding"`
	Version       uint64                `json:"version"`
	Nodes         map[dirNodeID]dirNode `json:"nodes"`
	Files         map[string]dirNodeID  `json:"files,omitempty"`
	FileTrashOps  uint64                `json:"fileTrashOps,omitempty"`
	FileRenames   uint64                `json:"fileRenames,omitempty"`
	FolderRenames uint64                `json:"folderRenames,omitempty"`
	MountedStage  *folderMountedStage   `json:"mountedStage,omitempty"`
}

type folderMountedStage struct {
	ID             string    `json:"id"`
	Parent         dirNodeID `json:"parent"`
	ApprovedSHA256 string    `json:"approvedSHA256"`
}

type folderFrame struct {
	Format    string          `json:"format"`
	Index     diskImage       `json:"index"`
	Namespace json.RawMessage `json:"namespace"`
}

type FolderRecord struct {
	ID       string `json:"id"`
	Parent   string `json:"parent"`
	Name     string `json:"name"`
	Revision uint64 `json:"revision"`
}

type FolderListing struct {
	Version      uint64         `json:"version"`
	Generation   uint64         `json:"generation"`
	Current      FolderRecord   `json:"current"`
	Children     []FolderRecord `json:"children"`
	Items        []Item         `json:"items,omitempty"`
	Trash        []Item         `json:"trash,omitempty"`
	MountedMedia string         `json:"mountedMedia,omitempty"`
}

type FolderCreateRequest struct {
	Parent         string `json:"parent"`
	ParentRevision uint64 `json:"parentRevision"`
	Name           string `json:"name"`
	Version        uint64 `json:"version"`
	Generation     uint64 `json:"generation"`
}

type FolderMoveRequest struct {
	From           string `json:"from"`
	To             string `json:"to"`
	Folder         string `json:"folder"`
	FromRevision   uint64 `json:"fromRevision"`
	ToRevision     uint64 `json:"toRevision"`
	FolderRevision uint64 `json:"folderRevision"`
	Version        uint64 `json:"version"`
	Generation     uint64 `json:"generation"`
}

func (b FolderBinding) valid() bool {
	return validID(b.Store, "fs-") && validIdentityReference(b.Owner) && validIdentityReference(b.Epoch) &&
		(b.LargeMediaProfile == "" || b.LargeMediaProfile == MountedFolderMediaProfile)
}

func (n folderNamespace) graph() dirGraph {
	return dirGraph{
		Scope:   dirScope{Owner: n.Binding.Owner, Epoch: n.Binding.Epoch, Store: n.Binding.Store},
		Version: n.Version, Nodes: n.Nodes, Files: map[dirFileID]dirLeaf{}, Stages: map[dirStageID]string{},
	}
}

func validateFolderFrame(b FolderBinding, d diskImage, n folderNamespace) error {
	core := d
	core.Records = []diskRecord{}
	stageLimit := MaxFolderUploadBytes
	if n.MountedStage != nil {
		proof := n.MountedStage
		if b.LargeMediaProfile != MountedFolderMediaProfile || len(d.Stages) != 1 ||
			proof.ID != d.Stages[0].Stage.ID || proof.Parent == dirRoot ||
			d.Stages[0].Stage.Bytes <= MaxFolderUploadBytes || !lowerHex(proof.ApprovedSHA256, 64) {
			return invalid()
		}
		if _, exists := n.Nodes[proof.Parent]; !exists ||
			folderNameHeld(&d, n, proof.Parent, d.Stages[0].Stage.Name) {
			return invalid()
		}
		stageLimit = folderItemCeiling(b, proof.Parent, d.Stages[0].Stage.Name)
	}
	if !b.valid() || n.Binding != b || n.Version == 0 || n.Version > d.Generation ||
		n.Version < uint64(len(n.Nodes)+len(n.Files)) ||
		d.Schema != 1 || d.CatalogVersion != 0 || len(d.Intents)+len(d.Receipts) != 0 ||
		d.Records == nil || len(d.Records) != len(n.Files) || len(d.Records)+len(d.Stages) > MaxFilesPerOwner ||
		len(d.Stages) > 1 || validateDiskWithStageLimit(core, b.Store, stageLimit) != nil || dirValidate(n.graph()) != nil {
		return invalid()
	}
	folders, err := folderFileCounts(b, d, n)
	if err != nil {
		return err
	}
	// Relative to an equivalent creation-only tree, a move contributes
	// two revisions at the old parent and one at the moved object.
	// A rename contributes one at its parent and one at the renamed entry.
	// File revisions are counted separately from directory revisions.
	children := make(map[dirNodeID]uint64, len(n.Nodes))
	for _, node := range n.Nodes {
		if node.Parent != "" {
			children[node.Parent]++
		}
	}
	moves := n.Version - uint64(len(n.Nodes)+len(n.Files))
	fileOps := uint64(0)
	trashed := uint64(0)
	for _, r := range d.Records {
		extra := r.Item.Revision - 1
		if r.Item.Trashed {
			if extra == 0 {
				return invalid()
			}
			trashed++
		}
		if extra > moves-fileOps {
			return invalid()
		}
		fileOps += extra
	}
	if n.FileRenames > fileOps || n.FileTrashOps > fileOps-n.FileRenames ||
		trashed > n.FileTrashOps || (n.FileTrashOps-trashed)%2 != 0 {
		return invalid()
	}
	singleParentOps := n.FileRenames + n.FileTrashOps
	folderOps := moves - fileOps
	if n.FolderRenames > folderOps {
		return invalid()
	}
	budget := 3*(folderOps-n.FolderRenames) + 2*n.FolderRenames + 2*(fileOps-singleParentOps) + singleParentOps
	for id, node := range n.Nodes {
		base := 1 + children[id] + folders[id]
		if node.Rev < base {
			return invalid()
		}
		extra := node.Rev - base
		if extra > 2*moves || extra > budget {
			return invalid()
		}
		budget -= extra
	}
	if budget != 0 {
		return invalid()
	}
	return nil
}

func InitialFolderMedia(binding FolderBinding) ([]byte, error) {
	raw, err := InitialImage(binding.Store)
	if err != nil || !binding.valid() {
		return nil, invalid()
	}
	initial, err := ValidateImage(raw, binding.Store)
	if err != nil {
		return nil, err
	}
	n := folderNamespace{Binding: binding, Version: 1, Nodes: map[dirNodeID]dirNode{
		dirRoot: {Name: dirRoot, Rev: 1},
	}}
	return encodeFolderFrame(binding, initial.image, n)
}

func encodeFolderFrame(b FolderBinding, d diskImage, n folderNamespace) ([]byte, error) {
	if err := validateFolderFrame(b, d, n); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(n)
	if err != nil {
		return nil, err
	}
	format := ownedFolderFormat
	if n.Version > uint64(len(n.Nodes)) {
		format = ownedFolderMoveFormat
	}
	if d.Generation != n.Version || len(n.Files) != 0 || len(d.Stages) != 0 {
		format = ownedFolderFileFormat
	}
	if slices.ContainsFunc(d.Records, func(r diskRecord) bool { return r.Item.Revision > 1 }) {
		format = ownedFolderFileMoveFormat
	}
	if n.FileRenames != 0 {
		format = ownedFolderRenameFormat
	}
	if n.FileTrashOps != 0 {
		format = ownedFolderTrashFormat
	}
	if slices.ContainsFunc(d.Records, func(r diskRecord) bool { return r.Item.Bytes > legacyFolderUploadBytes }) ||
		slices.ContainsFunc(d.Stages, func(s diskStage) bool { return s.Stage.Bytes > legacyFolderUploadBytes }) {
		format = ownedFolderLargeFormat
	}
	if n.FolderRenames != 0 {
		format = ownedFolderDirectoryRenameFormat
	}
	if b.LargeMediaProfile == MountedFolderMediaProfile {
		format = ownedFolderMountedMediaFormat
	}
	frame, err := json.Marshal(folderFrame{format, d, raw})
	if err != nil || len(frame) > MaxIndexBytes-dirReserve {
		return nil, invalid()
	}
	return frame, nil
}

func folderFormat(b FolderBinding) privateIndexFormat {
	withoutScope := func(diskImage) ([]byte, error) { return nil, invalid() }
	encode := func(d diskImage, x privateIndexExtension) ([]byte, error) {
		var n folderNamespace
		if x.unresolved || json.Unmarshal(x.payload, &n) != nil {
			return nil, invalid()
		}
		return encodeFolderFrame(b, d, n)
	}
	out := privateIndexFormat{
		initial: func(id string) ([]byte, error) {
			if id != b.Store {
				return nil, invalid()
			}
			return InitialFolderMedia(b)
		},
		decode: func(raw []byte, id string) (ValidatedImage, error) {
			var frame folderFrame
			var n folderNamespace
			if id != b.Store || len(raw) == 0 || len(raw) > MaxIndexBytes-dirReserve ||
				json.Unmarshal(raw, &frame) != nil || (frame.Format != ownedFolderFormat && frame.Format != ownedFolderMoveFormat && frame.Format != ownedFolderFileFormat && frame.Format != ownedFolderFileMoveFormat && frame.Format != ownedFolderRenameFormat && frame.Format != ownedFolderTrashFormat && frame.Format != ownedFolderLargeFormat && frame.Format != ownedFolderDirectoryRenameFormat && frame.Format != ownedFolderMountedMediaFormat) ||
				json.Unmarshal(frame.Namespace, &n) != nil {
				return ValidatedImage{}, invalid()
			}
			canonical, err := encodeFolderFrame(b, frame.Index, n)
			if err != nil || !bytes.Equal(raw, canonical) {
				return ValidatedImage{}, invalid()
			}
			return ValidatedImage{image: frame.Index, raw: bytes.Clone(raw), extension: privateIndexExtension{payload: bytes.Clone(frame.Namespace)}}, nil
		},
		encode: withoutScope, reserve: withoutScope,
		encodeExtension: encode, reserveExtension: encode,
	}
	if b.LargeMediaProfile == MountedFolderMediaProfile {
		out.retireStage = func(id string, x privateIndexExtension) (privateIndexExtension, error) {
			var n folderNamespace
			if json.Unmarshal(x.payload, &n) != nil || n.Binding != b || x.unresolved {
				return x, invalid()
			}
			if n.MountedStage == nil {
				return x, nil
			}
			if n.MountedStage.ID != id {
				return x, invalid()
			}
			n.MountedStage = nil
			encoded, err := json.Marshal(n)
			return privateIndexExtension{payload: encoded}, err
		}
	}
	return out
}

// OpenFolderMedia verifies a separately enrolled exact media type and scope. It
// never creates, migrates, or infers authorization from old media. Ownership of
// the storage handle transfers only on success.
func OpenFolderMedia(storage Storage, binding FolderBinding) (*FolderMedia, error) {
	return OpenFolderMediaContext(context.Background(), storage, binding)
}

// OpenFolderMediaContext limits upfront binding and inventory verification to a request.
func OpenFolderMediaContext(ctx context.Context, storage Storage, binding FolderBinding) (*FolderMedia, error) {
	if !binding.valid() {
		return nil, failure("files_storage_unavailable")
	}
	s, err := openWithFormatAndInventoryContext(ctx, storage, binding.Store, folderFormat(binding), false)
	if err != nil {
		return nil, err
	}
	return &FolderMedia{store: s, binding: binding}, nil
}

func (f *FolderMedia) Close() error { return f.store.Close() }

func (f *FolderMedia) admit(a Access) error {
	p, err := f.store.principal(a)
	if err != nil || !sameOwner(f.binding.Owner, f.binding.Epoch, p) {
		return failure("files_forbidden")
	}
	return nil
}

func (f *FolderMedia) snapshot() (*diskImage, folderNamespace, error) {
	s := f.store
	s.mu.Lock()
	d, x, unavailable := s.d, s.extension, s.closed || s.readBlockedLocked()
	s.mu.Unlock()
	var n folderNamespace
	if unavailable || json.Unmarshal(x.payload, &n) != nil || n.Binding != f.binding {
		return nil, n, failure("files_storage_uncertain")
	}
	return d, n, nil
}

func folderRecord(id dirNodeID, n dirNode) FolderRecord {
	return FolderRecord{ID: string(id), Parent: string(n.Parent), Name: n.Name, Revision: n.Rev}
}

func (f *FolderMedia) List(a Access, parent string) (FolderListing, error) {
	if err := f.admit(a); err != nil {
		return FolderListing{}, err
	}
	if err := f.store.begin(); err != nil {
		return FolderListing{}, err
	}
	defer f.store.end()
	d, n, err := f.snapshot()
	if err != nil {
		return FolderListing{}, err
	}
	p, ok := n.Nodes[dirNodeID(parent)]
	if !ok {
		return FolderListing{}, failure("files_not_found")
	}
	out := FolderListing{Version: n.Version, Generation: d.Generation, Current: folderRecord(dirNodeID(parent), p), Children: []FolderRecord{}}
	if parent != dirRoot && f.binding.LargeMediaProfile == MountedFolderMediaProfile {
		out.MountedMedia = MountedFolderMediaProfile
	}
	for id, node := range n.Nodes {
		if string(node.Parent) == parent {
			out.Children = append(out.Children, folderRecord(id, node))
		}
	}
	out.Items = folderItems(d, n, dirNodeID(parent), false)
	out.Trash = folderItems(d, n, dirNodeID(parent), true)
	sort.Slice(out.Children, func(i, j int) bool { return NameKey(out.Children[i].Name) < NameKey(out.Children[j].Name) })
	if a.Check() != nil {
		return FolderListing{}, failure("files_forbidden")
	}
	if blocked, closed := f.store.AuthorityState(); blocked || closed {
		return FolderListing{}, failure("files_storage_uncertain")
	}
	return out, nil
}

func (f *FolderMedia) Create(a Access, req FolderCreateRequest) (FolderRecord, error) {
	if err := f.admit(a); err != nil {
		return FolderRecord{}, err
	}
	if ValidateName(req.Name) != nil {
		return FolderRecord{}, invalid()
	}
	s := f.store
	if err := s.begin(); err != nil {
		return FolderRecord{}, err
	}
	defer s.end()
	ctx, stop := context.WithTimeout(a.Context(), ControlTimeout)
	defer stop()
	if err := s.acquire(ctx, true); err != nil {
		return FolderRecord{}, err
	}
	defer s.release()
	if ctx.Err() != nil || a.Check() != nil {
		return FolderRecord{}, failure("files_forbidden")
	}
	d, n, err := f.snapshot()
	if err != nil {
		return FolderRecord{}, err
	}
	parent := dirNodeID(req.Parent)
	p, ok := n.Nodes[parent]
	if !ok || req.ParentRevision != p.Rev || req.Version != n.Version || req.Generation != d.Generation {
		return FolderRecord{}, failure("files_conflict")
	}
	if len(n.Nodes) >= dirMaxNodes || n.Version >= MaxSafeInteger || p.Rev >= MaxSafeInteger {
		return FolderRecord{}, failure("files_capacity")
	}
	if len(d.Stages) != 0 || folderNameHeld(d, n, parent, req.Name) {
		return FolderRecord{}, failure("files_conflict")
	}
	id, err := newID("d-")
	if err != nil {
		return FolderRecord{}, err
	}
	node := dirNode{Parent: parent, Name: req.Name, Rev: 1}
	n.Nodes = maps.Clone(n.Nodes)
	p.Rev++
	n.Nodes[parent] = p
	n.Nodes[dirNodeID(id)] = node
	n.Version++
	next := *d
	next.Generation++
	if err := f.commit(a, ctx, d, next, n); err != nil {
		return FolderRecord{}, err
	}
	return folderRecord(dirNodeID(id), node), nil
}

func (f *FolderMedia) Move(a Access, req FolderMoveRequest) (FolderRecord, error) {
	if err := f.admit(a); err != nil {
		return FolderRecord{}, err
	}
	s := f.store
	if err := s.begin(); err != nil {
		return FolderRecord{}, err
	}
	defer s.end()
	ctx, stop := context.WithTimeout(a.Context(), ControlTimeout)
	defer stop()
	if err := s.acquire(ctx, true); err != nil {
		return FolderRecord{}, err
	}
	defer s.release()
	if ctx.Err() != nil || a.Check() != nil {
		return FolderRecord{}, failure("files_forbidden")
	}
	d, n, err := f.snapshot()
	if err != nil {
		return FolderRecord{}, err
	}
	if d.Generation != req.Generation || len(d.Stages) != 0 ||
		folderNameHeld(d, n, dirNodeID(req.To), n.Nodes[dirNodeID(req.Folder)].Name) {
		return FolderRecord{}, failure("files_conflict")
	}
	graph, err := dirBindSnapshot(n.graph())
	if err != nil {
		return FolderRecord{}, failure("files_storage_uncertain")
	}
	id := dirNodeID(req.Folder)
	nextGraph, err := dirMove(graph, dirMoveRequest{
		Scope: graph.value.Scope, Version: req.Version, Generation: req.Generation,
		From: dirNodeID(req.From), To: dirNodeID(req.To), Folder: id,
		FromRev: req.FromRevision, ToRev: req.ToRevision, FolderRev: req.FolderRevision,
	})
	if err != nil {
		return FolderRecord{}, failure("files_conflict")
	}
	n.Nodes, n.Version = nextGraph.Nodes, nextGraph.Version
	next := *d
	next.Generation++
	if err := f.commit(a, ctx, d, next, n); err != nil {
		return FolderRecord{}, err
	}
	return folderRecord(id, n.Nodes[id]), nil
}

// Mutations hold the existing mutation lane across validation and CAS.
func (f *FolderMedia) commit(a Access, ctx context.Context, d *diskImage, next diskImage, n folderNamespace) error {
	s := f.store
	if _, err := encodeFolderFrame(f.binding, next, n); err != nil {
		return invalid()
	}
	encoded, err := json.Marshal(n)
	if err != nil {
		return invalid()
	}
	if err := a.AdmitMutation(func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if ctx.Err() != nil || s.closed || s.readBlockedLocked() || s.d != d || s.mutation {
			return failure("files_conflict")
		}
		s.mutation = true
		return nil
	}); err != nil {
		return err
	}
	defer func() { s.mu.Lock(); s.mutation = false; s.mu.Unlock() }()
	if err := s.commitPrivateMedia(next, privateIndexExtension{payload: encoded}); err != nil {
		return err
	}
	if a.Check() != nil {
		return failure("files_storage_uncertain")
	}
	return nil
}
