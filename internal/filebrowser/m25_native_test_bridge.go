//go:build happy_m25_native_proof

package filebrowser

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

type folderTestNamespace struct {
	Scope      dirScope
	Version    uint64
	Nodes      map[dirNodeID]dirNode
	Placements map[dirFileID]dirNodeID
	Receipts   []FolderTestReceipt
	Pending    *FolderTestReceipt
}
type folderTestMedia struct {
	Schema    int                  `json:"schema"`
	Current   freshV3Current       `json:"current"`
	Evidence  []diskReceipt        `json:"legacyReceiptEvidence"`
	Namespace *folderTestNamespace `json:"namespace"`
}
type FolderTestReceipt struct {
	ID, Plan, Digest, Status string
	Request                  dirMoveRequest
	ResultGeneration         uint64
}
type FolderTestPlan struct {
	id, receipt, digest string
	req                 dirMoveRequest
	issued              principal
	expires             time.Time
}
type FolderTestList struct {
	Folders map[string]string
	Files   map[string]Item
}

func folderTestHash(p FolderTestPlan) string {
	return dirJSONHash(struct {
		ID, Receipt string
		Move        dirMoveRequest
		ExpiresAt   time.Time
	}{p.id, p.receipt, p.req, p.expires})
}

func folderTestGraph(d diskImage, n folderTestNamespace) (dirGraph, error) {
	if n.Scope.Store != d.StoreID || len(n.Receipts) > dirMaxHistory || n.Receipts == nil {
		return dirGraph{}, invalid()
	}
	g := dirGraph{Scope: n.Scope, Version: n.Version, Nodes: n.Nodes, Files: map[dirFileID]dirLeaf{}, Stages: map[dirStageID]string{}}
	for _, r := range d.Records {
		if r.Owner != n.Scope.Owner || r.Epoch != n.Scope.Epoch {
			return dirGraph{}, invalid()
		}
		id := dirFileID(r.Item.ID)
		parent, ok := n.Placements[id]
		if !ok {
			parent = dirRoot
		}
		g.Files[id] = dirLeaf{Parent: parent, Blob: string(r.Blob), Name: r.Item.Name, Bytes: int(r.Item.Bytes), Hash: r.Item.SHA256, Revision: r.Item.Revision, Trashed: r.Item.Trashed}
	}
	for id := range n.Placements {
		if _, ok := g.Files[id]; !ok {
			return dirGraph{}, invalid()
		}
	}
	for _, r := range d.Stages {
		if r.Owner != n.Scope.Owner || r.Epoch != n.Scope.Epoch {
			return dirGraph{}, invalid()
		}
		g.Stages[dirStageID(r.Stage.ID)] = r.Stage.Name
	}
	if dirValidate(g) != nil {
		return dirGraph{}, invalid()
	}
	known := map[string]bool{}
	last := uint64(0)
	check := func(r FolderTestReceipt, want string) bool {
		if !validID(r.ID, "r-") || !validID(r.Plan, "p-") || known[r.ID] || known[r.Plan] || !lowerHex(r.Digest, 64) || r.Request.Scope != n.Scope ||
			r.Status != want || r.Request.Generation > MaxSafeInteger-2 || r.ResultGeneration != r.Request.Generation+2 || r.ResultGeneration <= last {
			return false
		}
		known[r.ID] = true
		known[r.Plan] = true
		last = r.ResultGeneration
		return true
	}
	for _, r := range n.Receipts {
		if !check(r, "committed") || r.ResultGeneration > d.Generation {
			return dirGraph{}, invalid()
		}
	}
	if n.Pending != nil && (!check(*n.Pending, "unknown") || n.Pending.ResultGeneration != d.Generation+1 || len(d.Intents) != 0) {
		return dirGraph{}, invalid()
	}
	return g, nil
}
func folderTestEncode(d diskImage, x privateIndexExtension, published bool) ([]byte, error) {
	if published && validateDisk(d, d.StoreID) != nil {
		return nil, invalid()
	}
	var ns *folderTestNamespace
	if len(x.payload) > 0 {
		if json.Unmarshal(x.payload, &ns) != nil || ns == nil || x.unresolved != (ns.Pending != nil) {
			return nil, invalid()
		}
		if published {
			if _, e := folderTestGraph(d, *ns); e != nil {
				return nil, e
			}
		}
	}
	return json.Marshal(folderTestMedia{3, freshV3Current{d.Schema, d.StoreID, d.Generation, d.CatalogVersion, d.Records, d.Stages, d.Intents}, d.Receipts, ns})
}
func folderTestDecode(raw []byte, id string) (ValidatedImage, error) {
	if len(raw) > MaxIndexBytes {
		return ValidatedImage{}, invalid()
	}
	var out folderTestMedia
	if json.Unmarshal(raw, &out) != nil || out.Schema != 3 {
		return ValidatedImage{}, invalid()
	}
	c := out.Current
	d := diskImage{c.FileSchema, c.StoreID, c.Generation, c.CatalogVersion, c.Records, c.Stages, c.Intents, out.Evidence}
	if validateDisk(d, id) != nil {
		return ValidatedImage{}, invalid()
	}
	var x privateIndexExtension
	if out.Namespace != nil {
		if _, e := folderTestGraph(d, *out.Namespace); e != nil {
			return ValidatedImage{}, e
		}
		x = folderTestExt(*out.Namespace)
	}
	canonical, e := folderTestEncode(d, x, true)
	if e != nil || !bytes.Equal(canonical, raw) {
		return ValidatedImage{}, invalid()
	}
	return ValidatedImage{image: d, raw: bytes.Clone(raw), extension: x}, nil
}
func folderTestExt(n folderTestNamespace) privateIndexExtension {
	raw, _ := json.Marshal(n)
	return privateIndexExtension{payload: raw, unresolved: n.Pending != nil}
}
func folderTestFormat() privateIndexFormat {
	return privateIndexFormat{
		initial: FolderTestInitial, decode: folderTestDecode,
		encode:           func(d diskImage) ([]byte, error) { return folderTestEncode(d, privateIndexExtension{}, true) },
		reserve:          func(d diskImage) ([]byte, error) { return folderTestEncode(d, privateIndexExtension{}, false) },
		encodeExtension:  func(d diskImage, x privateIndexExtension) ([]byte, error) { return folderTestEncode(d, x, true) },
		reserveExtension: func(d diskImage, x privateIndexExtension) ([]byte, error) { return folderTestEncode(d, x, false) },
	}
}
func FolderTestInitial(id string) ([]byte, error) {
	old, e := InitialImage(id)
	if e != nil {
		return nil, e
	}
	v, e := ValidateImage(old, id)
	if e != nil {
		return nil, e
	}
	return folderTestEncode(v.image, privateIndexExtension{}, true)
}
func OpenFolderTestStore(s Storage, id string) (*Store, error) {
	return openWithFormat(s, id, folderTestFormat())
}
func InspectFolderTestStore(ctx context.Context, s ReadStorage, id string) (Inspection, error) {
	v, e := inspectWithFormat(ctx, s, id, false, folderTestFormat())
	return v.result, e
}
func (s *Store) folderTestCurrent(p principal, allowBlocked bool) (*diskImage, folderTestNamespace, error) {
	s.mu.Lock()
	d, x, blocked, closed := s.d, s.extension, s.blocked, s.closed
	s.mu.Unlock()
	var ns folderTestNamespace
	if closed || (blocked || x.unresolved) && !allowBlocked {
		return nil, ns, failure("files_storage_uncertain")
	}
	sc := dirScope{p.owner, p.epoch, d.StoreID}
	if len(x.payload) == 0 {
		ns = folderTestNamespace{Scope: sc, Nodes: map[dirNodeID]dirNode{dirRoot: {Name: dirRoot, Rev: 1}}, Placements: map[dirFileID]dirNodeID{}, Receipts: []FolderTestReceipt{}}
	} else if json.Unmarshal(x.payload, &ns) != nil || ns.Scope != sc {
		return nil, ns, failure("files_not_found")
	}
	return d, ns, nil
}

// All mutating test helpers use the production transaction token and live
// admission callback, with the common Store CAS/fence (no adapter side write).
func (s *Store) folderTestRun(a Access, fn func(principal, *diskImage, folderTestNamespace) error) error {
	p, e := s.principal(a)
	if e != nil {
		return e
	}
	if e = s.begin(); e != nil {
		return e
	}
	defer s.end()
	ctx, cancel := context.WithTimeout(a.Context(), ControlTimeout)
	defer cancel()
	if e = s.acquire(ctx, true); e != nil {
		return e
	}
	defer s.release()
	if ctx.Err() != nil || a.Check() != nil {
		return failure("files_forbidden")
	}
	d, n, e := s.folderTestCurrent(p, false)
	if e != nil {
		return e
	}
	return fn(p, d, n)
}
func (s *Store) folderTestAdmit(a Access, d *diskImage) error {
	return a.AdmitMutation(func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.closed || s.blocked || s.d != d || s.mutation || len(s.previews) != 0 || len(d.Intents) != 0 || len(d.Stages) != 0 {
			return failure("files_conflict")
		}
		s.mutation = true
		return nil
	})
}
func (s *Store) folderTestEnd() { s.mu.Lock(); s.mutation = false; s.mu.Unlock() }
func (s *Store) folderTestFund(d diskImage, n folderTestNamespace, gen uint64) error {
	d.Generation = gen
	raw, e := s.format.publish(d, folderTestExt(n))
	if e != nil || len(raw) == 0 || len(raw)+256 > MaxIndexBytes {
		return failure("files_capacity")
	}
	return nil
}
func (s *Store) folderTestMutate(a Access, apply func(*diskImage, *folderTestNamespace) error) error {
	return s.folderTestRun(a, func(_ principal, d *diskImage, n folderTestNamespace) error {
		if d.Generation == MaxSafeInteger || n.Version == MaxSafeInteger {
			return failure("files_capacity")
		}
		if e := apply(d, &n); e != nil {
			return e
		}
		n.Version++
		if _, e := folderTestGraph(*d, n); e != nil {
			return e
		}
		if e := s.folderTestFund(*d, n, d.Generation+1); e != nil {
			return e
		}
		if e := s.folderTestAdmit(a, d); e != nil {
			return e
		}
		defer s.folderTestEnd()
		return s.commitPrivateMedia(*d, folderTestExt(n))
	})
}
func (s *Store) CreateOwnedFolderTest(a Access, parent, name string) (string, error) {
	id, e := newID("d-")
	if e != nil {
		return "", e
	}
	e = s.folderTestMutate(a, func(d *diskImage, n *folderTestNamespace) error {
		p, exists := n.Nodes[dirNodeID(parent)]
		if !exists || p.Rev >= MaxSafeInteger || ValidateName(name) != nil {
			return invalid()
		}
		p.Rev++
		n.Nodes[dirNodeID(parent)] = p
		n.Nodes[dirNodeID(id)] = dirNode{Parent: dirNodeID(parent), Name: name, Rev: 1}
		return nil
	})
	if e != nil {
		return "", e
	}
	return id, nil
}
func (s *Store) PlaceOwnedFileTest(a Access, file, parent string) error {
	return s.folderTestMutate(a, func(d *diskImage, n *folderTestNamespace) error {
		found := false
		for _, r := range d.Records {
			if r.Item.ID == file && r.Owner == n.Scope.Owner && r.Epoch == n.Scope.Epoch && !r.Item.Trashed {
				found = true
			}
		}
		if !found {
			return invalid()
		}
		p, ok := n.Nodes[dirNodeID(parent)]
		if !ok || p.Rev >= MaxSafeInteger {
			return invalid()
		}
		p.Rev++
		n.Nodes[dirNodeID(parent)] = p
		n.Placements[dirFileID(file)] = dirNodeID(parent)
		return nil
	})
}
func (s *Store) PreviewOwnedFolderMoveTest(a Access, file, to string) (FolderTestPlan, error) {
	var plan FolderTestPlan
	e := s.folderTestRun(a, func(p principal, d *diskImage, n folderTestNamespace) error {
		g, e := folderTestGraph(*d, n)
		if e != nil {
			return e
		}
		node, ok := n.Nodes[dirNodeID(file)]
		if !ok {
			return invalid()
		}
		destination, ok := n.Nodes[dirNodeID(to)]
		if !ok {
			return invalid()
		}
		source, ok := n.Nodes[node.Parent]
		if !ok {
			return invalid()
		}
		req := dirMoveRequest{Scope: n.Scope, Version: n.Version, Generation: d.Generation, From: node.Parent, To: dirNodeID(to), Folder: dirNodeID(file), FromRev: source.Rev, ToRev: destination.Rev, FolderRev: node.Rev}
		snap, e := dirBindSnapshot(g)
		if e != nil {
			return e
		}
		if _, e = dirMove(snap, req); e != nil {
			return e
		}
		id, e := newID("p-")
		if e != nil {
			return e
		}
		rid, e := newID("r-")
		if e != nil {
			return e
		}
		plan = FolderTestPlan{id: id, receipt: rid, req: req, issued: p, expires: time.Now().Add(PreviewLifetime)}
		plan.digest = folderTestHash(plan)
		return nil
	})
	return plan, e
}
func (s *Store) ExecuteOwnedFolderMoveTest(a Access, plan FolderTestPlan) (FolderTestReceipt, error) {
	var receipt FolderTestReceipt
	e := s.folderTestRun(a, func(p principal, d *diskImage, n folderTestNamespace) error {
		if p != plan.issued || !time.Now().Before(plan.expires) || plan.digest != folderTestHash(plan) ||
			d.Generation != plan.req.Generation || d.Generation > MaxSafeInteger-2 || len(n.Receipts) >= dirMaxHistory {
			return failure("files_conflict")
		}
		g, e := folderTestGraph(*d, n)
		if e != nil {
			return e
		}
		snap, e := dirBindSnapshot(g)
		if e != nil {
			return e
		}
		next, e := dirMove(snap, plan.req)
		if e != nil {
			return e
		}
		receipt = FolderTestReceipt{ID: plan.receipt, Plan: plan.id, Digest: plan.digest, Status: "unknown", Request: plan.req, ResultGeneration: d.Generation + 2}
		prepared := n
		prepared.Pending = &receipt
		terminal := n
		terminal.Nodes = next.Nodes
		terminal.Version = next.Version
		finalReceipt := receipt
		finalReceipt.Status = "committed"
		terminal.Receipts = append(append([]FolderTestReceipt{}, n.Receipts...), finalReceipt)
		if e = s.folderTestFund(*d, prepared, d.Generation+1); e != nil {
			return e
		}
		if e = s.folderTestFund(*d, terminal, d.Generation+2); e != nil {
			return e
		}
		if e = s.folderTestAdmit(a, d); e != nil {
			return e
		}
		defer s.folderTestEnd()
		if e = s.commitPrivateMedia(*d, folderTestExt(prepared)); e != nil {
			return e
		}
		if e = s.commitPrivateMedia(*d, folderTestExt(terminal)); e != nil {
			return e
		}
		receipt = finalReceipt
		return nil
	})
	return receipt, e
}
func (s *Store) OwnedFolderListTest(a Access, parent string) (FolderTestList, error) {
	p, e := s.principal(a)
	if e != nil {
		return FolderTestList{}, e
	}
	d, n, e := s.folderTestCurrent(p, false)
	if e != nil {
		return FolderTestList{}, e
	}
	if _, ok := n.Nodes[dirNodeID(parent)]; !ok {
		return FolderTestList{}, invalid()
	}
	children := FolderTestList{Folders: map[string]string{}, Files: map[string]Item{}}
	for id, folder := range n.Nodes {
		if string(folder.Parent) == parent {
			children.Folders[string(id)] = folder.Name
		}
	}
	for _, r := range d.Records {
		par, ok := n.Placements[dirFileID(r.Item.ID)]
		if !ok {
			par = dirRoot
		}
		if string(par) == parent && sameOwner(r.Owner, r.Epoch, p) && !r.Item.Trashed {
			children.Files[r.Item.ID] = r.Item
		}
	}
	if a.Check() != nil {
		return FolderTestList{}, failure("files_forbidden")
	}
	return children, nil
}
func (s *Store) OwnedFolderReceiptTest(a Access, plan FolderTestPlan) (FolderTestReceipt, error) {
	p, e := s.principal(a)
	if e != nil {
		return FolderTestReceipt{}, e
	}
	_, n, e := s.folderTestCurrent(p, true)
	if e != nil {
		return FolderTestReceipt{}, e
	}
	finish := func(r FolderTestReceipt) (FolderTestReceipt, error) {
		if a.Check() != nil {
			return FolderTestReceipt{}, failure("files_forbidden")
		}
		return r, nil
	}

	if n.Pending != nil && n.Pending.Plan == plan.id && n.Pending.Digest == plan.digest {
		return finish(*n.Pending)
	}
	for _, r := range n.Receipts {
		if r.Plan == plan.id && r.Digest == plan.digest {
			return finish(r)
		}
	}
	return FolderTestReceipt{}, failure("files_not_found")
}

type freshV3Current struct {
	FileSchema     int          `json:"fileSchema"`
	StoreID        string       `json:"storeId"`
	Generation     uint64       `json:"generation"`
	CatalogVersion uint64       `json:"catalogVersion"`
	Records        []diskRecord `json:"records"`
	Stages         []diskStage  `json:"stages"`
	Intents        []diskIntent `json:"intents"`
}
