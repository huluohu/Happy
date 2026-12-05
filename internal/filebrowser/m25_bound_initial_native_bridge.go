//go:build happy_m25_native_proof

package filebrowser

import "context"

// InspectBoundInitialNativeProof is not built into the runtime. It only
// exposes the exact private fresh reader to the separate native custody test.
func InspectBoundInitialNativeProof(ctx context.Context, storage ReadStorage, owner, epoch, store, incarnation string) (Inspection, error) {
	return inspectInitialFolderV3(ctx, storage, initialFolderBinding{OwnerID: owner, OwnerEpoch: epoch, StoreID: store, Incarnation: incarnation})
}

// InitialBoundNativeProofBytes is only compiled for disposable proof fixtures.
func InitialBoundNativeProofBytes(owner, epoch, store, incarnation string) ([]byte, error) {
	raw, _, err := canonicalInitialFolderFrame(initialFolderBinding{owner, epoch, store, incarnation}, store)
	return raw, err
}
