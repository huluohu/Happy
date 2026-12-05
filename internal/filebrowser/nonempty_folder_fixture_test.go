package filebrowser

import (
	"context"
	"crypto/sha256"
	"encoding/json"
)

type NonemptyFixture func(context.Context, ReadStorage, string) (nonemptyFolderView, error)

func NewNonemptyFixture(prior []byte, binding [4]string, main [32]byte, variant ...string) ([]byte, NonemptyFixture, error) {
	v, e := ValidateImage(prior, binding[2])
	if e != nil {
		return nil, nil, e
	}
	b := initialFolderBinding{binding[0], binding[1], binding[2], binding[3]}
	id := dirNodeID("d-11111111111111111111111111111111")
	f := nonemptyFolderFrame{Schema: 3, Binding: b, Main: main, Current: v.image, Nodes: map[dirNodeID]dirNode{
		dirRoot: {"", dirRoot, 1}, id: {dirRoot, "Owned archive", 1},
	}, Placements: map[dirFileID]dirNodeID{dirFileID(v.image.Records[0].Item.ID): id}}
	if len(variant) > 0 {
		switch variant[0] {
		case "folded collision":
			f.Nodes["d-22222222222222222222222222222222"] = dirNode{dirRoot, "OWNED ARCHIVE", 1}
		case "noncanonical Unicode":
			f.Nodes[id] = dirNode{dirRoot, "Café", 1}
		case "cycle":
			f.Nodes[id] = dirNode{id, "Owned archive", 1}
		case "wrong main":
			f.Main[0] ^= 1
		case "foreign incarnation":
			f.Binding.Incarnation = "mi-22222222222222222222222222222222"
		case "later generation":
			f.Current.Generation++
		case "pending":
			f.Current.Intents = []diskIntent{{}}
		case "changed receipt":
			f.Current.Receipts = append([]diskReceipt(nil), v.image.Receipts...)
			f.Current.Receipts[0].Receipt.RecordedAt = f.Current.Receipts[0].Receipt.RecordedAt.Add(1)
		case "digest-only history": // compressed below
		}
	}
	exact, e := json.Marshal(f)
	history, e2 := json.Marshal(v.image.Receipts)
	if e != nil {
		return nil, nil, e
	}
	if e2 != nil {
		return nil, nil, e2
	}
	if len(variant) > 0 && variant[0] == "digest-only history" {
		h := sha256.Sum256(history)
		history = h[:]
	}
	expected := nonemptyFolderExpectation{b, main, sha256.Sum256(exact), v.image.Generation, v.image.CatalogVersion, history}
	return exact, func(ctx context.Context, s ReadStorage, parent string) (nonemptyFolderView, error) {
		return inspectNonemptyFolder(ctx, s, expected, dirNodeID(parent))
	}, nil
}
