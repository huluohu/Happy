package filebrowser

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"sort"
)

// The caller must obtain these exact values independently of media framing,
// from a tracked trusted origin. In particular, History is the original
// complete canonical receipt evidence, not a hash asserted by the frame.
type nonemptyFolderExpectation struct {
	Binding                    initialFolderBinding
	Main, Outer                [32]byte
	Generation, CatalogVersion uint64
	History                    []byte
}

type nonemptyFolderFrame struct {
	Schema     int                     `json:"schema"`
	Binding    initialFolderBinding    `json:"binding"`
	Main       [32]byte                `json:"main"`
	Current    diskImage               `json:"current"`
	Nodes      map[dirNodeID]dirNode   `json:"nodes"`
	Placements map[dirFileID]dirNodeID `json:"placements"`
}

type nonemptyFolderChild struct {
	ID, Name string
	Revision uint64
}
type nonemptyFolderView struct {
	Folders []nonemptyFolderChild
	Files   []Item
}

// This deliberately closed first slice supports one prior committed ordinary
// publication, exactly one active file and validated bounded folder placement.
// There is no writer, old-format adoption, mutation history or prepared state.
func inspectNonemptyFolder(ctx context.Context, medium ReadStorage, expected nonemptyFolderExpectation, parent dirNodeID) (nonemptyFolderView, error) {
	refuse := func() (nonemptyFolderView, error) { return nonemptyFolderView{}, invalid() }
	b := expected.Binding
	initial, _, err := canonicalInitialFolderFrame(b, b.StoreID)
	if err != nil || expected.Main == ([32]byte{}) || expected.Outer == ([32]byte{}) || expected.Generation <= 1 ||
		expected.CatalogVersion != 1 || len(expected.History) == 0 || len(expected.History) > 16384 {
		return refuse()
	}
	history := bytes.Clone(expected.History)
	var result nonemptyFolderView
	reader := privateIndexReader{
		initial: func(id string) ([]byte, error) {
			if id != b.StoreID {
				return nil, invalid()
			}
			return initial, nil
		},
		decode: func(raw []byte, id string) (ValidatedImage, error) {
			deny := func() (ValidatedImage, error) { return ValidatedImage{}, invalid() }
			if id != b.StoreID || sha256.Sum256(raw) != expected.Outer {
				return deny()
			}
			var f nonemptyFolderFrame
			if json.Unmarshal(raw, &f) != nil || f.Schema != 3 || f.Binding != b || f.Main != expected.Main {
				return deny()
			}
			exact, e := json.Marshal(f)
			if e != nil || !bytes.Equal(raw, exact) {
				return deny()
			}
			d := f.Current
			if d.Generation != expected.Generation || d.CatalogVersion != expected.CatalogVersion ||
				len(d.Records) != 1 || len(d.Receipts) != 1 || len(d.Stages) != 0 || len(d.Intents) != 0 ||
				len(f.Placements) != 1 || len(f.Nodes) < 2 || validateDisk(d, id) != nil {
				return deny()
			}
			original, e := json.Marshal(d.Receipts)
			if e != nil || !bytes.Equal(original, history) {
				return deny()
			}
			r, j := d.Records[0], d.Receipts[0]
			if r.Owner != b.OwnerID || r.Epoch != b.OwnerEpoch || r.Item.Trashed || j.Owner != b.OwnerID || j.Epoch != b.OwnerEpoch ||
				j.Receipt.Operation != "publish" || j.Receipt.Status != "committed" || j.Receipt.After != r.Item {
				return deny()
			}
			fileID := dirFileID(r.Item.ID)
			at, ok := f.Placements[fileID]
			if !ok || at == dirRoot {
				return deny()
			}
			g := dirGraph{
				Scope: dirScope{b.OwnerID, b.OwnerEpoch, id}, Version: d.CatalogVersion, Nodes: f.Nodes,
				Files: map[dirFileID]dirLeaf{fileID: {Parent: at, Blob: string(r.Blob), Name: r.Item.Name, Hash: r.Item.SHA256, Bytes: int(r.Item.Bytes), Revision: r.Item.Revision}},
			}
			if dirValidate(g) != nil {
				return deny()
			}
			if _, ok = f.Nodes[parent]; !ok {
				return deny()
			}
			view := nonemptyFolderView{Folders: []nonemptyFolderChild{}, Files: []Item{}}
			for child, n := range f.Nodes {
				if n.Parent == parent {
					view.Folders = append(view.Folders, nonemptyFolderChild{string(child), n.Name, n.Rev})
				}
			}
			sort.Slice(view.Folders, func(i, j int) bool { return view.Folders[i].ID < view.Folders[j].ID })
			if at == parent {
				view.Files = append(view.Files, r.Item)
			}
			result = view // Published only after exact inventory, blob hash and outer recheck.
			return ValidatedImage{image: d, raw: bytes.Clone(raw)}, nil
		},
	}
	got, e := inspectWithIndexReader(ctx, medium, b.StoreID, false, reader)
	if e != nil || got.result.Empty || got.result.Unresolved != 0 || got.result.Fingerprint != expected.Outer {
		return refuse()
	}
	return result, nil
}
