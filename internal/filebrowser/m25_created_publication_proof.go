//go:build happy_m25_native_proof

package filebrowser

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
)

type nativeCreatedCheckpoint struct {
	raw        []byte
	generation uint64
	tree       nativeCreateTree
	target     string
}

func (f NativeV3FixtureFormat) NativeProofPlacementTarget() (string, uint64) {
	if f.created == nil {
		return NativeProofFolder, 1
	}
	return f.created.target, f.created.tree.Nodes[dirNodeID(f.created.target)].Rev
}
func (f NativeV3FixtureFormat) placementFrame(d diskImage, ledger *nativePlacementLedger) nativePlacementFrame {
	frame := nativePlacementFrame{nonemptyFolderFrame: f.frame(d), Evidence: ledger}
	if f.created != nil {
		frame.CreationCheckpoint = f.created.raw
	}
	return frame
}

// Introduces no write when switching tagged readers. Source must be the
// exact independently captured Store-produced directory checkpoint.
func (f NativeV3FixtureFormat) WithNativeCreatedCheckpoint(raw []byte, sha [32]byte, target string, known NativeCreateReceipt) (NativeV3FixtureFormat, error) {
	deny := func() (NativeV3FixtureFormat, error) { return NativeV3FixtureFormat{}, invalid() }
	if f.created != nil || sha256.Sum256(raw) != sha || target == dirRoot || known.Review.ID != target {
		return deny()
	}
	got, e := f.createFormat().decode(raw, f.binding.StoreID)
	if e != nil || len(got.extension.payload) == 0 {
		return deny()
	}
	var tree nativeCreateTree
	if json.Unmarshal(got.extension.payload, &tree) != nil {
		return deny()
	}
	present := false
	for _, r := range tree.History {
		if r == known {
			present = true
		}
	}
	if !present || tree.Nodes[dirNodeID(target)].Rev == 0 {
		return deny()
	}
	f.created = &nativeCreatedCheckpoint{bytes.Clone(raw), got.image.Generation, tree, target}
	return f, nil
}
func (f NativeV3FixtureFormat) NativeCreatedCheckpoint(ctx context.Context, media ReadStorage) ([]byte, error) {
	v, e := inspectWithFormat(ctx, media, f.binding.StoreID, false, f.privateProofFormat())
	if e != nil || v.result.Unresolved > 0 || f.created == nil {
		return nil, invalid()
	}
	var raw nativePlacementFrame
	if json.Unmarshal(v.image.Raw, &raw) != nil || !bytes.Equal(raw.CreationCheckpoint, f.created.raw) {
		return nil, invalid()
	}
	return bytes.Clone(raw.CreationCheckpoint), nil
}
