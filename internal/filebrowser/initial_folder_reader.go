package filebrowser

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
)

// initialFolderBinding must come from the independently validated enrolled
// management guard, never from the media bytes. This type checks grammar, not
// enrollment, authority, randomness of the incarnation, or activation.
type initialFolderBinding struct {
	OwnerID     string `json:"ownerId"`
	OwnerEpoch  string `json:"ownerEpoch"`
	StoreID     string `json:"storeId"`
	Incarnation string `json:"mediaIncarnation"`
}

type initialFolderCurrent struct {
	Files    []diskRecord  `json:"files"`
	Stages   []diskStage   `json:"stages"`
	Intents  []diskIntent  `json:"intents"`
	Receipts []diskReceipt `json:"receipts"`
}

type initialFolderRoot struct {
	ID       string `json:"id"`
	Revision uint64 `json:"revision"`
}

type initialFolderNamespace struct {
	Root       initialFolderRoot `json:"root"`
	Folders    []struct{}        `json:"folders"`
	Placements []struct{}        `json:"placements"`
}

type initialFolderFrame struct {
	Schema         int                    `json:"schema"`
	Binding        initialFolderBinding   `json:"binding"`
	Generation     uint64                 `json:"generation"`
	CatalogVersion uint64                 `json:"catalogVersion"`
	Current        initialFolderCurrent   `json:"current"`
	Namespace      initialFolderNamespace `json:"namespace"`
}

// The only possible successfully read frame is computed independently of
// input. Never parse arbitrary persisted history, and never offer bytes to a
// writer. A future mutable schema needs its own reviewed custody and codecs.
func canonicalInitialFolderFrame(binding initialFolderBinding, store string) ([]byte, diskImage, error) {
	if binding.StoreID != store || !validID(store, "fs-") || !validIdentityReference(binding.OwnerID) ||
		!validIdentityReference(binding.OwnerEpoch) || !validID(binding.Incarnation, "mi-") {
		return nil, diskImage{}, invalid()
	}
	current := initialFolderCurrent{[]diskRecord{}, []diskStage{}, []diskIntent{}, []diskReceipt{}}
	p := diskImage{
		Schema: 1, StoreID: store, Generation: 1, CatalogVersion: 0,
		Records: current.Files, Stages: current.Stages, Intents: current.Intents, Receipts: current.Receipts,
	}
	frame := initialFolderFrame{
		Schema: 3, Binding: binding, Generation: p.Generation, CatalogVersion: p.CatalogVersion, Current: current,
		Namespace: initialFolderNamespace{initialFolderRoot{dirRoot, 1}, []struct{}{}, []struct{}{}},
	}
	raw, err := json.Marshal(frame)
	return raw, p, err
}

// InitialFolderMediaFingerprint computes an exact candidate initial fingerprint.
// It supplies no bytes to a writer, touches no storage, and does not authorize
// layout, migration, inspection, or a format choice. The caller owns binding.
func InitialFolderMediaFingerprint(owner, epoch, store, incarnation string) ([32]byte, error) {
	raw, _, err := canonicalInitialFolderFrame(initialFolderBinding{OwnerID: owner, OwnerEpoch: epoch, StoreID: store, Incarnation: incarnation}, store)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(raw), nil
}

func inspectInitialFolderV3(ctx context.Context, storage ReadStorage, binding initialFolderBinding) (Inspection, error) {
	// The package-private reader is deliberately uncalled by normal runtime.
	// The common inventory validates the real outer bytes throughout and
	// rejects orphans, including temporary files; readiness is not inferred.
	expected, model, err := canonicalInitialFolderFrame(binding, binding.StoreID)
	if err != nil {
		return Inspection{}, invalid()
	}
	reader := privateIndexReader{
		decode: func(raw []byte, store string) (ValidatedImage, error) {
			if store != binding.StoreID || !bytes.Equal(raw, expected) {
				return ValidatedImage{}, invalid()
			}
			return ValidatedImage{image: model, raw: bytes.Clone(raw)}, nil
		},
		initial: func(store string) ([]byte, error) {
			if store != binding.StoreID {
				return nil, invalid()
			}
			return expected, nil
		},
	}
	got, err := inspectWithIndexReader(ctx, storage, binding.StoreID, false, reader)
	if err != nil || !got.result.Empty || got.result.Unresolved != 0 {
		return Inspection{}, invalid()
	}
	return got.result, nil
}

// InspectReadOnlyFreshFolderMedia supplies no Store and no running selector.
// Its caller must retain the independently validated approved binding.
func InspectReadOnlyFreshFolderMedia(ctx context.Context, media ReadStorage, owner, epoch, store, incarnation string) (Inspection, error) {
	return inspectInitialFolderV3(ctx, media, initialFolderBinding{owner, epoch, store, incarnation})
}
