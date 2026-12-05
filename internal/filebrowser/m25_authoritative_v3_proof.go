//go:build happy_m25_native_proof

package filebrowser

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
)

const NativeProofFolder = "d-22222222222222222222222222222222"

type NativeV3FixtureFormat struct {
	binding initialFolderBinding
	main    [32]byte
	created *nativeCreatedCheckpoint
}
type NativeV3FixtureState struct {
	Generation, CatalogVersion uint64
	StageState                 string
	Pending, Files             int
}

func NewNativeV3FixtureFormat(owner, epoch, store, incarnation string, main [32]byte) NativeV3FixtureFormat {
	return NativeV3FixtureFormat{binding: initialFolderBinding{owner, epoch, store, incarnation}, main: main}
}
func (f NativeV3FixtureFormat) frame(d diskImage) nonemptyFolderFrame {
	parent := dirNodeID("d-11111111111111111111111111111111")
	nodes := map[dirNodeID]dirNode{dirRoot: {"", dirRoot, 1}, parent: {dirRoot, "归档", 1}, NativeProofFolder: {parent, "资料", 1}}
	if f.created != nil {
		nodes = f.created.tree.Nodes
	}
	target, _ := f.NativeProofPlacementTarget()
	placement := map[dirFileID]dirNodeID{}
	for _, r := range d.Records {
		placement[dirFileID(r.Item.ID)] = dirNodeID(target)
	}
	return nonemptyFolderFrame{3, f.binding, f.main, d, nodes, placement}
}
func (f NativeV3FixtureFormat) valid(d diskImage) bool {
	if validateDisk(d, f.binding.StoreID) != nil || len(d.Records) > 1 || len(d.Receipts) > 1 || len(d.Stages) > 2 || d.CatalogVersion > 1 {
		return false
	}
	owns := func(owner, epoch string) bool { return owner == f.binding.OwnerID && epoch == f.binding.OwnerEpoch }
	for _, r := range d.Records {
		if !owns(r.Owner, r.Epoch) || r.Item.Trashed {
			return false
		}
	}
	for _, r := range d.Stages {
		if !owns(r.Owner, r.Epoch) {
			return false
		}
	}
	for _, r := range d.Receipts {
		if !owns(r.Owner, r.Epoch) || r.Receipt.Operation != "publish" {
			return false
		}
	}
	for _, r := range d.Intents {
		if !owns(r.Evidence.Owner, r.Evidence.Epoch) || r.Evidence.Receipt.Operation != "publish" {
			return false
		}
	}
	return true
}
func (f NativeV3FixtureFormat) initial(store string) ([]byte, error) {
	if f.created != nil {
		if store != f.binding.StoreID {
			return nil, invalid()
		}
		return bytes.Clone(f.created.raw), nil
	}
	raw, _, e := canonicalInitialFolderFrame(f.binding, store)
	return raw, e
}
func (f NativeV3FixtureFormat) decode(raw []byte, store string) (ValidatedImage, error) {
	deny := func() (ValidatedImage, error) { return ValidatedImage{}, invalid() }
	expected, d, e := canonicalInitialFolderFrame(f.binding, store)
	if e != nil || len(raw) > MaxIndexBytes || f.main == ([32]byte{}) {
		return deny()
	}
	if f.created == nil && bytes.Equal(expected, raw) {
		return ValidatedImage{image: d, raw: bytes.Clone(raw)}, nil
	}
	if f.created != nil && bytes.Equal(f.created.raw, raw) {
		d.Generation = f.created.generation
		return ValidatedImage{image: d, raw: bytes.Clone(raw)}, nil
	}
	var got nativePlacementFrame
	if json.Unmarshal(raw, &got) != nil || got.Current.Generation <= 1 || !f.valid(got.Current) ||
		(f.created != nil && got.Current.Generation <= f.created.generation) {

		return deny()
	}
	x := privateIndexExtension{}
	if got.Evidence != nil {
		if !f.validPlacement(got.Current, *got.Evidence) {
			return deny()
		}
		payload, e := json.Marshal(got.Evidence)
		if e != nil {
			return deny()
		}
		x = privateIndexExtension{payload, got.Evidence.Outcome == "unknown"}
	}
	exact, e := json.Marshal(f.placementFrame(got.Current, got.Evidence))
	if e != nil || !bytes.Equal(exact, raw) {
		return deny()
	}
	return ValidatedImage{image: got.Current, raw: bytes.Clone(raw), extension: x}, nil
}
func (f NativeV3FixtureFormat) Open(media Storage) (*Store, error) {
	return openWithFormat(media, f.binding.StoreID, f.privateProofFormat())
}
func (f NativeV3FixtureFormat) privateProofFormat() privateIndexFormat {
	return privateIndexFormat{
		initial: f.initial, decode: f.decode,
		encode: func(d diskImage) ([]byte, error) {
			if !f.valid(d) {
				return nil, invalid()
			}
			return json.Marshal(f.placementFrame(d, nil))
		},
		reserve:          func(d diskImage) ([]byte, error) { return json.Marshal(f.placementFrame(d, nil)) },
		encodeExtension:  func(d diskImage, x privateIndexExtension) ([]byte, error) { return f.encodePlacement(d, x, true) },
		reserveExtension: func(d diskImage, x privateIndexExtension) ([]byte, error) { return f.encodePlacement(d, x, false) },
	}
}
func (f NativeV3FixtureFormat) Observe(im Image) (NativeV3FixtureState, error) {
	if im.Identity.SHA256 != sha256.Sum256(im.Raw) || !im.Identity.Present {
		return NativeV3FixtureState{}, invalid()
	}
	v, e := f.decode(im.Raw, f.binding.StoreID)
	if e != nil {
		return NativeV3FixtureState{}, e
	}
	d := v.image
	out := NativeV3FixtureState{Generation: d.Generation, CatalogVersion: d.CatalogVersion, Files: len(d.Records), Pending: len(d.Intents)}
	if len(d.Stages) == 1 {
		out.StageState = d.Stages[0].Stage.Status
	}
	return out, nil
}
func (f NativeV3FixtureFormat) InspectPublished(ctx context.Context, media ReadStorage, exactOuter [32]byte, pre NativeV3FixtureState, receipt Receipt, key string) (nonemptyFolderView, error) {
	if pre.CatalogVersion != 0 || pre.StageState != "ready" || pre.Pending != 0 || pre.Files != 0 || receipt.Status != "committed" || receipt.Operation != "publish" {
		return nonemptyFolderView{}, invalid()
	}
	history, e := json.Marshal([]diskReceipt{{f.binding.OwnerID, f.binding.OwnerEpoch, digestText(key), receipt}})
	if e != nil {
		return nonemptyFolderView{}, e
	}
	expected := nonemptyFolderExpectation{f.binding, f.main, exactOuter, pre.Generation + 2, pre.CatalogVersion + 1, history}
	return inspectNonemptyFolder(ctx, media, expected, NativeProofFolder)
}

// Tagged fixture entry point only. Durable placement evidence is not yet
// written; this only guards the original ordinary Store admission.
func (f NativeV3FixtureFormat) ExecuteAtNativeProofMedia(s *Store, a Access, id, key string, outer [32]byte, version NativeV3FixtureState) (Receipt, error) {
	if a.OwnerID() != f.binding.OwnerID || a.IdentityEpoch() != f.binding.OwnerEpoch || outer == ([32]byte{}) || version.StageState != "ready" || version.Pending != 0 || version.Files != 0 {
		return Receipt{}, invalid()
	}
	return s.executeAtMedia(a, id, key, &exactPublicationMedia{ImageIdentity{Present: true, SHA256: outer}, version.Generation, version.CatalogVersion, nil})
}
