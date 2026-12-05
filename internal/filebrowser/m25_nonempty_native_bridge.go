//go:build happy_m25_native_proof

package filebrowser

import (
	"context"
	"crypto/sha256"
	"encoding/json"
)

type NativeNonemptyProofRead func(context.Context, ReadStorage, string) (nonemptyFolderView, error)

// Fixture-only bridge: retains the exact received ordinary publication and
// canonical history from the separate actually performed native commit.
func BuildNativeNonemptyProof(prior Image, receipt Receipt, owner, epoch, store, incarnation string, predecessor [32]byte) ([]byte, NativeNonemptyProofRead, error) {
	v, e := ValidateImage(prior.Raw, store)
	if e != nil || !prior.Identity.Present || prior.Identity.SHA256 != sha256.Sum256(prior.Raw) || len(v.image.Records) != 1 || len(v.image.Receipts) != 1 {
		return nil, nil, invalid()
	}
	original, _ := json.Marshal(v.image.Receipts[0].Receipt)
	observed, _ := json.Marshal(receipt)
	if string(original) != string(observed) || receipt.Status != "committed" || receipt.Operation != "publish" || v.image.Receipts[0].Owner != owner || v.image.Receipts[0].Epoch != epoch {
		return nil, nil, invalid()
	}
	b := initialFolderBinding{owner, epoch, store, incarnation}
	parent := dirNodeID("d-11111111111111111111111111111111")
	nested := dirNodeID("d-22222222222222222222222222222222")
	result := nonemptyFolderFrame{3, b, predecessor, v.image, map[dirNodeID]dirNode{dirRoot: {"", dirRoot, 1}, parent: {dirRoot, "归档", 1}, nested: {parent, "资料", 1}}, map[dirFileID]dirNodeID{dirFileID(receipt.FileID): nested}}
	raw, e := json.Marshal(result)
	history, he := json.Marshal(v.image.Receipts)
	if e != nil || he != nil {
		return nil, nil, invalid()
	}
	expected := nonemptyFolderExpectation{b, predecessor, sha256.Sum256(raw), v.image.Generation, v.image.CatalogVersion, history}
	return raw, func(ctx context.Context, s ReadStorage, parent string) (nonemptyFolderView, error) {
		return inspectNonemptyFolder(ctx, s, expected, dirNodeID(parent))
	}, nil
}
