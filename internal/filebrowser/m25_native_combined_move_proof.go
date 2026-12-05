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

type NativeCombinedMoveFormat struct {
	parent NativeV3FixtureFormat
	prior  []byte
	hash   [32]byte
	disk   diskImage
	graph  dirGraph
}
type nativeCombinedMovePlan struct {
	Binding initialFolderBinding
	Prior   [32]byte
	Request dirMoveRequest
	ID      string
	Expires time.Time
}
type NativeCombinedMoveApproval struct {
	plan   nativeCombinedMovePlan
	who    principal
	digest [32]byte
}
type NativeCombinedMoveReceipt struct {
	Plan       nativeCombinedMovePlan
	Digest     [32]byte
	ID, Status string
	Generation uint64
}
type nativeCombinedMovePayload struct {
	Nodes   map[dirNodeID]dirNode
	Receipt NativeCombinedMoveReceipt
}
type nativeCombinedMoveFrame struct {
	Schema            int
	FrozenPublication json.RawMessage
	Current           diskImage
	Move              nativeCombinedMovePayload
}

// A move session starts only from a separately trusted completed publication
// checkpoint and original receipt; no rewriting or flattening existing history.
func (f NativeV3FixtureFormat) WithNativeMovement(prior []byte, want [32]byte, receipt Receipt) (NativeCombinedMoveFormat, error) {
	deny := func() (NativeCombinedMoveFormat, error) { return NativeCombinedMoveFormat{}, invalid() }
	if f.created == nil || sha256.Sum256(prior) != want || receipt.Status != "committed" {
		return deny()
	}
	v, e := f.decode(prior, f.binding.StoreID)
	if e != nil || v.extension.unresolved || len(v.extension.payload) == 0 || len(v.image.Records) != 1 || len(v.image.Receipts) != 1 || len(v.image.Stages)+len(v.image.Intents) != 0 {
		return deny()
	}
	observed, _ := json.Marshal(v.image.Receipts[0].Receipt)
	original, _ := json.Marshal(receipt)
	if !bytes.Equal(observed, original) {
		return deny()
	}
	r := v.image.Records[0]
	g := dirGraph{Scope: dirScope{f.binding.OwnerID, f.binding.OwnerEpoch, f.binding.StoreID}, Version: uint64(len(f.created.tree.History)),
		Nodes: maps.Clone(f.created.tree.Nodes), Files: map[dirFileID]dirLeaf{dirFileID(r.Item.ID): {Parent: dirNodeID(f.created.target), Blob: string(r.Blob), Name: r.Item.Name, Hash: r.Item.SHA256, Bytes: int(r.Item.Bytes), Revision: r.Item.Revision}}}
	if dirValidate(g) != nil {
		return deny()
	}
	return NativeCombinedMoveFormat{f, bytes.Clone(prior), want, v.image, g}, nil
}
func (f NativeCombinedMoveFormat) expected(r NativeCombinedMoveReceipt) (nativeCombinedMovePayload, error) {
	p := r.Plan
	raw, e := json.Marshal(p)
	if e != nil || sha256.Sum256(raw) != r.Digest || p.Binding != f.parent.binding || p.Prior != f.hash || !validID(p.ID, "p-") || !validID(r.ID, "r-") ||
		p.Request.Generation != f.disk.Generation {
		return nativeCombinedMovePayload{}, invalid()
	}
	bound, e := dirBindSnapshot(f.graph)
	if e != nil {
		return nativeCombinedMovePayload{}, e
	}
	moved, e := dirMove(bound, p.Request)
	if e != nil {
		return nativeCombinedMovePayload{}, e
	}
	switch r.Status {
	case "unknown":
		if r.Generation != f.disk.Generation+1 {
			return nativeCombinedMovePayload{}, invalid()
		}
		return nativeCombinedMovePayload{f.graph.Nodes, r}, nil
	case "committed":
		if r.Generation != f.disk.Generation+2 {
			return nativeCombinedMovePayload{}, invalid()
		}
		return nativeCombinedMovePayload{moved.Nodes, r}, nil
	}
	return nativeCombinedMovePayload{}, invalid()
}
func (f NativeCombinedMoveFormat) format() privateIndexFormat {
	init := func(id string) ([]byte, error) {
		if id != f.parent.binding.StoreID {
			return nil, invalid()
		}
		return bytes.Clone(f.prior), nil
	}
	denyWrite := func(d diskImage) ([]byte, error) { return nil, invalid() }
	write := func(d diskImage, x privateIndexExtension) ([]byte, error) {
		var move nativeCombinedMovePayload
		if json.Unmarshal(x.payload, &move) != nil || x.unresolved != (move.Receipt.Status == "unknown") || d.Generation != move.Receipt.Generation {
			return nil, invalid()
		}
		expected, e := f.expected(move.Receipt)
		if e != nil {
			return nil, e
		}
		canonical, e := json.Marshal(expected)
		if e != nil || !bytes.Equal(canonical, x.payload) {
			return nil, invalid()
		}
		want := f.disk
		want.Generation = d.Generation
		l, _ := json.Marshal(d)
		r, _ := json.Marshal(want)
		if !bytes.Equal(l, r) {
			return nil, invalid()
		}
		return json.Marshal(nativeCombinedMoveFrame{3, f.prior, d, move})
	}
	return privateIndexFormat{initial: init, encode: denyWrite, reserve: denyWrite, encodeExtension: write, reserveExtension: write,
		decode: func(raw []byte, id string) (ValidatedImage, error) {
			if id != f.parent.binding.StoreID || len(raw) > MaxIndexBytes {
				return ValidatedImage{}, invalid()
			}
			if bytes.Equal(raw, f.prior) {
				return ValidatedImage{image: f.disk, raw: bytes.Clone(raw)}, nil
			}
			var frame nativeCombinedMoveFrame
			if json.Unmarshal(raw, &frame) != nil {
				return ValidatedImage{}, invalid()
			}
			proof, e := json.Marshal(frame.Move)
			if e != nil {
				return ValidatedImage{}, e
			}
			x := privateIndexExtension{proof, frame.Move.Receipt.Status == "unknown"}
			got, e := write(frame.Current, x)
			if e != nil || !bytes.Equal(got, raw) {
				return ValidatedImage{}, invalid()
			}
			return ValidatedImage{image: frame.Current, raw: bytes.Clone(raw), extension: x}, nil
		}}
}
func (f NativeCombinedMoveFormat) Open(s Storage, exact [32]byte) (*Store, error) {
	format := f.format()
	decode := format.decode
	format.decode = func(raw []byte, id string) (ValidatedImage, error) {
		if exact == ([32]byte{}) || sha256.Sum256(raw) != exact {
			return ValidatedImage{}, invalid()
		}
		return decode(raw, id)
	}
	return openWithFormat(s, f.parent.binding.StoreID, format)
}
func (f NativeCombinedMoveFormat) Preview(s *Store, a Access, from, to, folder string) (*NativeCombinedMoveApproval, [32]byte, error) {
	deny := func() (*NativeCombinedMoveApproval, [32]byte, error) { return nil, [32]byte{}, invalid() }
	p, e := s.principal(a)
	if e != nil || p.owner != f.graph.Scope.Owner || p.epoch != f.graph.Scope.Epoch {
		return deny()
	}
	s.mu.Lock()
	intact := !s.blocked && !s.closed && s.identity.SHA256 == f.hash && len(s.extension.payload) == 0
	s.mu.Unlock()
	if !intact {
		return deny()
	}
	source, dest, node := f.graph.Nodes[dirNodeID(from)], f.graph.Nodes[dirNodeID(to)], f.graph.Nodes[dirNodeID(folder)]
	req := dirMoveRequest{f.graph.Scope, f.graph.Version, f.disk.Generation, dirNodeID(from), dirNodeID(to), dirNodeID(folder), source.Rev, dest.Rev, node.Rev}
	id, e := newID("p-")
	if e != nil {
		return deny()
	}
	plan := nativeCombinedMovePlan{f.parent.binding, f.hash, req, id, time.Now().UTC().Add(PreviewLifetime)}
	raw, e := json.Marshal(plan)
	if e != nil {
		return deny()
	}
	digest := sha256.Sum256(raw)
	if _, e = f.expected(NativeCombinedMoveReceipt{plan, digest, "r-00000000000000000000000000000000", "unknown", f.disk.Generation + 1}); e != nil {
		return deny()
	}
	return &NativeCombinedMoveApproval{plan, p, digest}, digest, nil
}
func (f NativeCombinedMoveFormat) Confirm(s *Store, a Access, review *NativeCombinedMoveApproval, consent [32]byte) (NativeCombinedMoveReceipt, [32]byte, error) {
	deny := func() (NativeCombinedMoveReceipt, [32]byte, error) {
		return NativeCombinedMoveReceipt{}, [32]byte{}, failure("files_conflict")
	}
	p, e := s.principal(a)
	if e != nil || review == nil || review.who != p || review.digest != consent {
		return deny()
	}
	if e = s.begin(); e != nil {
		return deny()
	}
	defer s.end()
	ctx, cancel := context.WithTimeout(a.Context(), ControlTimeout)
	defer cancel()
	if e = s.acquire(ctx, true); e != nil {
		return deny()
	}
	defer s.release()
	id, e := newID("r-")
	if e != nil || f.disk.Generation > MaxSafeInteger-2 {
		return deny()
	}
	pending := NativeCombinedMoveReceipt{review.plan, consent, id, "unknown", f.disk.Generation + 1}
	complete := pending
	complete.Status = "committed"
	complete.Generation++
	var media [2]privateIndexExtension
	for i, r := range []NativeCombinedMoveReceipt{pending, complete} {
		x, e := f.expected(r)
		if e != nil {
			return deny()
		}
		m, e := json.Marshal(x)
		if e != nil {
			return deny()
		}
		d := f.disk
		d.Generation = r.Generation
		media[i] = privateIndexExtension{m, i == 0}
		raw, e := s.format.publish(d, media[i])
		if e != nil || len(raw)+256 > MaxIndexBytes {
			return deny()
		}
	}
	if a.AdmitMutation(func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if ctx.Err() != nil || s.blocked || s.closed || s.identity.SHA256 != f.hash || s.d.Generation != f.disk.Generation || !time.Now().Before(review.plan.Expires) {
			return invalid()
		}
		return nil
	}) != nil {
		return deny()
	}
	if e = s.commitPrivateMedia(f.disk, media[0]); e != nil {
		return NativeCombinedMoveReceipt{}, [32]byte{}, e
	}
	if e = s.commitPrivateMedia(f.disk, media[1]); e != nil {
		return NativeCombinedMoveReceipt{}, [32]byte{}, e
	}
	s.mu.Lock()
	exact := s.identity.SHA256
	s.mu.Unlock()
	return complete, exact, nil
}
func (f NativeCombinedMoveFormat) List(s *Store, a Access, parent string, anchor [32]byte) (map[string]string, error) {
	p, e := s.principal(a)
	if e != nil || p.owner != f.graph.Scope.Owner || p.epoch != f.graph.Scope.Epoch {
		return nil, invalid()
	}
	s.mu.Lock()
	x := s.extension.copy()
	valid := !s.closed && !s.blocked && s.identity.SHA256 == anchor
	s.mu.Unlock()
	var m nativeCombinedMovePayload
	if !valid || x.unresolved || json.Unmarshal(x.payload, &m) != nil || m.Receipt.Status != "committed" || m.Nodes[dirNodeID(parent)].Rev == 0 || a.Check() != nil {
		return nil, invalid()
	}
	out := map[string]string{}
	for id, n := range m.Nodes {
		if string(n.Parent) == parent {
			out[string(id)] = n.Name
		}
	}
	for id, r := range f.graph.Files {
		if string(r.Parent) == parent {
			out[string(id)] = r.Name
		}
	}
	return out, nil
}
func (f NativeCombinedMoveFormat) Inspect(ctx context.Context, media ReadStorage, anchor [32]byte) (NativeCombinedMoveReceipt, []byte, error) {
	v, e := inspectWithFormat(ctx, media, f.parent.binding.StoreID, false, f.format())
	var m nativeCombinedMovePayload
	if e != nil || v.result.Fingerprint != anchor || v.result.Unresolved != 0 || v.validated.extension.unresolved ||
		json.Unmarshal(v.validated.extension.payload, &m) != nil || m.Receipt.Status != "committed" {
		return NativeCombinedMoveReceipt{}, nil, invalid()
	}
	return m.Receipt, bytes.Clone(f.prior), nil
}

// NativeMovedFixtureView contains only present folder/file metadata. The
// separate tagged startup reader supplies identity and exact original result.
type NativeMovedFixtureView struct {
	Folder, Parent, Name string
	Revision             uint64
	Files                []NativeMovedFixtureFile
}
type NativeMovedFixtureFile struct {
	ID, Name string
	Bytes    int64
	Revision uint64
}

func (f NativeCombinedMoveFormat) InspectMovedView(ctx context.Context, media ReadStorage, anchor [32]byte, known NativeCombinedMoveReceipt) (NativeMovedFixtureView, error) {
	deny := func() (NativeMovedFixtureView, error) { return NativeMovedFixtureView{}, invalid() }
	v, e := inspectWithFormat(ctx, media, f.parent.binding.StoreID, false, f.format())
	var move nativeCombinedMovePayload
	if e != nil || v.result.Fingerprint != anchor || v.result.Unresolved != 0 || v.validated.extension.unresolved ||
		json.Unmarshal(v.validated.extension.payload, &move) != nil || move.Receipt != known || known.Status != "committed" {
		return deny()
	}
	id := known.Plan.Request.Folder
	node, ok := move.Nodes[id]
	if !ok || node.Parent != known.Plan.Request.To {
		return deny()
	}
	result := NativeMovedFixtureView{Folder: string(id), Parent: string(node.Parent), Name: node.Name, Revision: node.Rev, Files: []NativeMovedFixtureFile{}}
	for _, r := range v.validated.image.Records {
		leaf, ok := f.graph.Files[dirFileID(r.Item.ID)]
		if ok && leaf.Parent == id {
			result.Files = append(result.Files, NativeMovedFixtureFile{r.Item.ID, r.Item.Name, r.Item.Bytes, r.Item.Revision})
		}
	}
	return result, nil
}

type NativeMoveHTTPDescription struct {
	ID, Folder, Source, Destination                                 string
	FolderRevision, SourceRevision, DestinationRevision, Generation uint64
	Expires                                                         time.Time
}

func (a *NativeCombinedMoveApproval) DescribeHTTPProof() NativeMoveHTTPDescription {
	r := a.plan.Request
	return NativeMoveHTTPDescription{a.plan.ID, string(r.Folder), string(r.From), string(r.To), r.FolderRev, r.FromRev, r.ToRev, r.Generation, a.plan.Expires}
}

// NativeHeadBeforeMove is a tagged proof projection from the already-authorized,
// live locked Store identity, not from candidate bytes or a caller-provided hash.
func (f NativeCombinedMoveFormat) NativeHeadBeforeMove(s *Store, a Access, r *NativeCombinedMoveApproval, consent [32]byte) ([32]byte, uint64, error) {
	p, e := s.principal(a)
	if e != nil || r == nil || r.digest != consent || r.who != p || a.Check() != nil {
		return [32]byte{}, 0, invalid()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.blocked || !s.identity.Present || s.identity.SHA256 != r.plan.Prior ||
		s.identity.SHA256 != f.hash || s.d.Generation != r.plan.Request.Generation ||
		s.extension.unresolved || !time.Now().Before(r.plan.Expires) {
		return [32]byte{}, 0, invalid()
	}
	return s.identity.SHA256, s.d.Generation, nil
}

func (f NativeCombinedMoveFormat) NativePublicationReceiptDigest() [32]byte {
	if len(f.disk.Receipts) != 1 {
		return [32]byte{}
	}
	b, e := json.Marshal(f.disk.Receipts[0].Receipt)
	if e != nil {
		return [32]byte{}
	}
	return sha256.Sum256(b)
}
