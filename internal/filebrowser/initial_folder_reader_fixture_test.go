package filebrowser

import "context"

func InspectInitialFolderV3Fixture(ctx context.Context, m ReadStorage, owner, epoch, store, incarnation string) (Inspection, error) {
	return inspectInitialFolderV3(ctx, m, initialFolderBinding{OwnerID: owner, OwnerEpoch: epoch, StoreID: store, Incarnation: incarnation})
}
