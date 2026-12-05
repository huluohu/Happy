//go:build happy_m25_native_proof

package filebrowser

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"maps"
	"time"
)

type nativeCreateExact struct {
	Binding                      initialFolderBinding
	Main, Prior                  [32]byte
	Generation, DirectoryVersion uint64
	Parent, Name, ID, Plan       string
	ParentRevision               uint64
	Expires                      time.Time
}
type NativeCreateReceipt struct {
	Review     nativeCreateExact
	Digest     [32]byte
	ID         string
	Generation uint64
	At         time.Time
}
type nativeCreateTree struct {
	Nodes   map[dirNodeID]dirNode
	History []NativeCreateReceipt
}
type nativeCreateFrame struct {
	Schema  int
	Binding initialFolderBinding
	Main    [32]byte
	Current diskImage
	Tree    nativeCreateTree
}
type NativeCreateApproval struct {
	exact  nativeCreateExact
	digest [32]byte
	who    principal
}

func nativeCreateGenesis() nativeCreateTree {
	return nativeCreateTree{map[dirNodeID]dirNode{dirRoot: {Name: dirRoot, Rev: 1}}, []NativeCreateReceipt{}}
}
func (f NativeV3FixtureFormat) createFrame(d diskImage, t nativeCreateTree) ([]byte, error) {
	return json.Marshal(nativeCreateFrame{3, f.binding, f.main, d, t})
}
func (f NativeV3FixtureFormat) applyCreate(tree nativeCreateTree, r NativeCreateReceipt, prior [32]byte, gen uint64) (nativeCreateTree, error) {
	deny := func() (nativeCreateTree, error) { return nativeCreateTree{}, invalid() }
	a := r.Review
	raw, e := json.Marshal(a)
	if e != nil || sha256.Sum256(raw) != r.Digest || a.Binding != f.binding || a.Main != f.main || a.Prior != prior || a.Generation != gen ||
		a.DirectoryVersion != uint64(len(tree.History)) || r.Generation != gen+1 || !r.At.Before(a.Expires) || r.At.IsZero() ||
		!validID(a.ID, "d-") || !validID(a.Plan, "p-") || !validID(r.ID, "r-") || len(tree.History) >= 16 {
		return deny()
	}
	for _, h := range tree.History {
		if h.ID == r.ID || h.Review.Plan == a.Plan {
			return deny()
		}
	}
	parent, ok := tree.Nodes[dirNodeID(a.Parent)]
	if !ok || parent.Rev != a.ParentRevision || parent.Rev >= MaxSafeInteger {
		return deny()
	}
	if _, exists := tree.Nodes[dirNodeID(a.ID)]; exists {
		return deny()
	}
	out := nativeCreateTree{maps.Clone(tree.Nodes), append(append([]NativeCreateReceipt{}, tree.History...), r)}
	parent.Rev++
	out.Nodes[dirNodeID(a.Parent)] = parent
	out.Nodes[dirNodeID(a.ID)] = dirNode{dirNodeID(a.Parent), a.Name, 1}
	if dirValidate(dirGraph{Scope: dirScope{f.binding.OwnerID, f.binding.OwnerEpoch, f.binding.StoreID}, Version: uint64(len(out.History)), Nodes: out.Nodes, Files: map[dirFileID]dirLeaf{}}) != nil {
		return deny()
	}
	return out, nil
}
func (f NativeV3FixtureFormat) createFormat() privateIndexFormat {
	decode := func(raw []byte, id string) (ValidatedImage, error) {
		deny := func() (ValidatedImage, error) { return ValidatedImage{}, invalid() }
		initial, d, e := canonicalInitialFolderFrame(f.binding, id)
		if e != nil || f.main == ([32]byte{}) || len(raw) > MaxIndexBytes {
			return deny()
		}
		if bytes.Equal(raw, initial) {
			return ValidatedImage{image: d, raw: bytes.Clone(raw)}, nil
		}
		var got nativeCreateFrame
		if json.Unmarshal(raw, &got) != nil || got.Schema != 3 || got.Binding != f.binding || got.Main != f.main || len(got.Tree.History) < 1 || len(got.Tree.History) > 16 {
			return deny()
		}
		tree := nativeCreateGenesis()
		predecessor := sha256.Sum256(initial)
		for _, r := range got.Tree.History {
			tree, e = f.applyCreate(tree, r, predecessor, d.Generation)
			if e != nil {
				return deny()
			}
			d.Generation++
			step, se := f.createFrame(d, tree)
			if se != nil {
				return deny()
			}
			predecessor = sha256.Sum256(step)
		}
		final, e := f.createFrame(d, tree)
		if e != nil || !bytes.Equal(final, raw) || validateDisk(d, id) != nil {
			return deny()
		}
		payload, e := json.Marshal(tree)
		if e != nil {
			return deny()
		}
		return ValidatedImage{image: d, raw: bytes.Clone(raw), extension: privateIndexExtension{payload: payload}}, nil
	}
	extension := func(d diskImage, x privateIndexExtension) ([]byte, error) {
		var tree nativeCreateTree
		if x.unresolved || json.Unmarshal(x.payload, &tree) != nil {
			return nil, invalid()
		}
		return f.createFrame(d, tree)
	}
	forbidden := func(d diskImage) ([]byte, error) { return nil, invalid() }
	return privateIndexFormat{decode: decode, initial: f.initial, encode: forbidden, reserve: forbidden, encodeExtension: extension, reserveExtension: extension}
}
func (f NativeV3FixtureFormat) OpenNativeCreateProof(media Storage) (*Store, error) {
	return openWithFormat(media, f.binding.StoreID, f.createFormat())
}
func (f NativeV3FixtureFormat) tree(s *Store, p principal) (*diskImage, ImageIdentity, nativeCreateTree, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.blocked || s.extension.unresolved || s.d.StoreID != f.binding.StoreID || p.owner != f.binding.OwnerID || p.epoch != f.binding.OwnerEpoch ||
		len(s.d.Records)+len(s.d.Receipts)+len(s.d.Intents)+len(s.d.Stages) > 0 {
		return nil, ImageIdentity{}, nativeCreateTree{}, invalid()
	}
	t := nativeCreateGenesis()
	if len(s.extension.payload) > 0 && json.Unmarshal(s.extension.payload, &t) != nil {
		return nil, ImageIdentity{}, nativeCreateTree{}, invalid()
	}
	return s.d, s.identity, t, nil
}
func (f NativeV3FixtureFormat) PreviewNativeCreate(s *Store, a Access, parent string, revision uint64, name string) (*NativeCreateApproval, [32]byte, error) {
	deny := func() (*NativeCreateApproval, [32]byte, error) { return nil, [32]byte{}, invalid() }
	p, e := s.principal(a)
	if e != nil {
		return deny()
	}
	d, i, t, e := f.tree(s, p)
	if e != nil || t.Nodes[dirNodeID(parent)].Rev != revision || revision == 0 || ValidateName(name) != nil {
		return deny()
	}
	id, e := newID("d-")
	if e != nil {
		return deny()
	}
	pid, e := newID("p-")
	if e != nil {
		return deny()
	}
	now := time.Now().UTC()
	plan := nativeCreateExact{f.binding, f.main, i.SHA256, d.Generation, uint64(len(t.History)), parent, name, id, pid, revision, now.Add(PreviewLifetime)}
	raw, e := json.Marshal(plan)
	if e != nil {
		return deny()
	}
	digest := sha256.Sum256(raw)
	testID := "r-00000000000000000000000000000000"
	if _, e = f.applyCreate(t, NativeCreateReceipt{plan, digest, testID, d.Generation + 1, now}, i.SHA256, d.Generation); e != nil {
		return deny()
	}
	return &NativeCreateApproval{plan, digest, p}, digest, nil
}
func (f NativeV3FixtureFormat) ConfirmNativeCreate(s *Store, a Access, approval *NativeCreateApproval, consent [32]byte) (NativeCreateReceipt, error) {
	deny := func() (NativeCreateReceipt, error) { return NativeCreateReceipt{}, failure("files_conflict") }
	p, e := s.principal(a)
	if e != nil || approval == nil || approval.who != p || approval.digest != consent {
		return deny()
	}
	if e = s.begin(); e != nil {
		return NativeCreateReceipt{}, e
	}
	defer s.end()
	ctx, cancel := context.WithTimeout(a.Context(), ControlTimeout)
	defer cancel()
	if e = s.acquire(ctx, true); e != nil {
		return NativeCreateReceipt{}, e
	}
	defer s.release()
	d, identity, tree, e := f.tree(s, p)
	if e != nil || !identity.Present || d.Generation >= MaxSafeInteger {
		return deny()
	}
	id, e := newID("r-")
	if e != nil {
		return deny()
	}
	receipt := NativeCreateReceipt{approval.exact, consent, id, d.Generation + 1, time.Now().UTC()}
	next, e := f.applyCreate(tree, receipt, identity.SHA256, d.Generation)
	if e != nil {
		return deny()
	}
	data, e := json.Marshal(next)
	if e != nil {
		return deny()
	}
	ext := privateIndexExtension{payload: data}
	draft := *d
	draft.Generation++
	outer, e := s.format.publish(draft, ext)
	if e != nil || len(outer) == 0 || len(outer)+256 > MaxIndexBytes {
		return deny()
	}
	if e = a.AdmitMutation(func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if ctx.Err() != nil || s.closed || s.blocked || s.d != d || s.identity != identity || !time.Now().Before(approval.exact.Expires) {
			return failure("files_conflict")
		}
		return nil
	}); e != nil {
		return deny()
	}
	if e = s.commitPrivateMedia(draft, ext); e != nil {
		return NativeCreateReceipt{}, e
	}
	return receipt, nil
}
func (f NativeV3FixtureFormat) NativeCreateList(s *Store, a Access, parent string) (map[string]string, error) {
	p, e := s.principal(a)
	if e != nil {
		return nil, e
	}
	_, _, t, e := f.tree(s, p)
	if e != nil || t.Nodes[dirNodeID(parent)].Rev == 0 {
		return nil, invalid()
	}
	out := map[string]string{}
	for id, n := range t.Nodes {
		if string(n.Parent) == parent {
			out[string(id)] = n.Name
		}
	}
	if a.Check() != nil {
		return nil, failure("files_forbidden")
	}
	return out, nil
}
func (f NativeV3FixtureFormat) NativeCreateReceipt(s *Store, a Access, id string) (NativeCreateReceipt, error) {
	p, e := s.principal(a)
	if e != nil {
		return NativeCreateReceipt{}, e
	}
	_, _, t, e := f.tree(s, p)
	if e != nil {
		return NativeCreateReceipt{}, e
	}
	for _, r := range t.History {
		if r.ID == id && a.Check() == nil {
			return r, nil
		}
	}
	return NativeCreateReceipt{}, failure("files_not_found")
}
